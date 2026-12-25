#include <string.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/stat.h>
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifdef TK_NEED_NET
#include <winsock2.h>
#include <ws2tcpip.h>
#endif
#include <windows.h>
#include <bcrypt.h>
#include <io.h>
#include <direct.h>
#ifdef TK_NEED_NET
static volatile LONG tk_wsa_ready = 0;
static void tk_wsa_init(void) {
    if (InterlockedCompareExchange(&tk_wsa_ready, 0, 0) != 2) {
        if (InterlockedCompareExchange(&tk_wsa_ready, 1, 0) == 0) {
            WSADATA wsa;
            if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
                InterlockedExchange(&tk_wsa_ready, 2);
            } else {
                InterlockedExchange(&tk_wsa_ready, 0);
            }
        } else {
            while (InterlockedCompareExchange(&tk_wsa_ready, 0, 0) == 1) {
                Sleep(0);
            }
        }
    }
}
#endif
#else
#include <unistd.h>
#include <time.h>
#ifdef TK_NEED_BUF_FS
#include <dirent.h>
#endif
#include <sys/mman.h>
#include <sys/types.h>
#ifdef TK_NEED_NET
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/time.h>
#include <arpa/inet.h>
#include <netinet/tcp.h>
#include <netdb.h>
#include <poll.h>
static inline int tk_socket_cloexec(int domain, int type, int proto) {
#ifdef SOCK_CLOEXEC
    int s = socket(domain, type | SOCK_CLOEXEC, proto);
#else
    int s = socket(domain, type, proto);
    if (s >= 0) (void)fcntl(s, F_SETFD, FD_CLOEXEC);
#endif
#ifdef SO_NOSIGPIPE
    if (s >= 0) {
        int one = 1;
        (void)setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
    }
#endif
    return s;
}
#endif
#endif

#ifdef TK_HAS_RT_DROP
extern int64_t tk_rt_str_copy_to_buf(int64_t id, uint8_t* dst, int64_t cap);
extern int64_t tk_rt_stdout_flush(void);
#endif

static TK_TLS int64_t tk_c11_live_handles = 0;

typedef struct {
    uint8_t* ptr;
    int64_t len;
    int64_t cap;
    size_t mmap_len;
    uint32_t gen;
    uint32_t alive;
} TkBuf;

typedef struct {
    int64_t* restrict ptr;
    int64_t len;
    int64_t cap;
    size_t mmap_len;
    uint32_t gen;
    uint32_t alive;
} TkArr;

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

#ifdef TK_MT
#include <stdatomic.h>
typedef struct {
    TkBuf* _Atomic chunks[1024];
    _Atomic uint32_t used;
    uint32_t cap;
} TkMtBufTable;
typedef struct {
    TkArr* _Atomic chunks[1024];
    _Atomic uint32_t used;
    uint32_t cap;
} TkMtArrTable;
static _Atomic uint32_t tk_global_tid_counter = 0;
static TkMtBufTable* _Atomic tk_mt_buf_tables[4096];
static TkMtArrTable* _Atomic tk_mt_arr_tables[4096];
static TK_TLS uint32_t tk_tls_tid = 0;
static TK_TLS uint32_t tk_tls_tid_prefix = 0;
static TK_TLS TkMtBufTable* tk_tls_buf_tbl = NULL;
static TK_TLS TkMtArrTable* tk_tls_arr_tbl = NULL;
static TK_TLS uint32_t* tk_buf_free_list = NULL;
static TK_TLS uint32_t tk_buf_free_len = 0;
static TK_TLS uint32_t tk_buf_free_cap = 0;
static TK_TLS uint32_t* tk_arr_free_list = NULL;
static TK_TLS uint32_t tk_arr_free_len = 0;
static TK_TLS uint32_t tk_arr_free_cap = 0;

static TK_NOINLINE uint32_t tk_tls_ensure_tid(void) {
    if (__builtin_expect(tk_tls_tid != 0U, 1)) return tk_tls_tid;
    for (uint32_t tries = 0; tries < 4096U; tries++) {
        uint32_t cand = (atomic_fetch_add_explicit(&tk_global_tid_counter, 1U, memory_order_relaxed) + 1U) & 0xFFFU;
        if (cand == 0U) cand = 1U;
        if (atomic_load_explicit(&tk_mt_buf_tables[cand], memory_order_acquire) == NULL &&
            atomic_load_explicit(&tk_mt_arr_tables[cand], memory_order_acquire) == NULL) {
            tk_tls_tid = cand;
            tk_tls_tid_prefix = (cand << 20) | 1U;
            return cand;
        }
    }
    uint32_t tid = (atomic_fetch_add_explicit(&tk_global_tid_counter, 1U, memory_order_relaxed) + 1U) & 0xFFFU;
    if (tid == 0U) tid = 1U;
    tk_tls_tid = tid;
    tk_tls_tid_prefix = (tid << 20) | 1U;
    return tid;
}

static inline uint32_t tk_tls_init_gen(void) {
    if (__builtin_expect(!tk_tls_tid_prefix, 0)) (void)tk_tls_ensure_tid();
    return tk_tls_tid_prefix;
}

static TK_NOINLINE TkMtBufTable* tk_mt_ensure_buf_tbl(void) {
    if (__builtin_expect(tk_tls_buf_tbl != NULL, 1)) return tk_tls_buf_tbl;
    uint32_t tid = tk_tls_ensure_tid();
    TkMtBufTable* tbl = (TkMtBufTable*)calloc(1, sizeof(TkMtBufTable));
    if (!tbl) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    atomic_init(&tbl->used, 1U);
    tbl->cap = 0U;
    tk_tls_buf_tbl = tbl;
    atomic_store_explicit(&tk_mt_buf_tables[tid], tbl, memory_order_release);
    return tbl;
}

static TK_NOINLINE TkMtArrTable* tk_mt_ensure_arr_tbl(void) {
    if (__builtin_expect(tk_tls_arr_tbl != NULL, 1)) return tk_tls_arr_tbl;
    uint32_t tid = tk_tls_ensure_tid();
    TkMtArrTable* tbl = (TkMtArrTable*)calloc(1, sizeof(TkMtArrTable));
    if (!tbl) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    atomic_init(&tbl->used, 1U);
    tbl->cap = 0U;
    tk_tls_arr_tbl = tbl;
    atomic_store_explicit(&tk_mt_arr_tables[tid], tbl, memory_order_release);
    return tbl;
}

TK_INLINE TkBuf* tk_buf_lookup(int64_t h) {
    uint64_t uh = (uint64_t)h;
    uint32_t idx = (uint32_t)(uh & 0xFFFFFFFFULL);
    uint32_t gen = (uint32_t)(uh >> 32);
    uint32_t owner_tid = gen >> 20;
    if (__builtin_expect(idx == 0U || owner_tid == 0U || owner_tid >= 4096U, 0)) return NULL;
    TkMtBufTable* tbl = __builtin_expect(owner_tid == tk_tls_tid && tk_tls_buf_tbl != NULL, 1)
        ? tk_tls_buf_tbl
        : atomic_load_explicit(&tk_mt_buf_tables[owner_tid], memory_order_acquire);
    if (__builtin_expect(!tbl || idx >= atomic_load_explicit(&tbl->used, memory_order_acquire), 0)) return NULL;
    uint32_t cidx = idx >> 10;
    if (__builtin_expect(cidx >= 1024U, 0)) return NULL;
    TkBuf* chunk = atomic_load_explicit(&tbl->chunks[cidx], memory_order_acquire);
    if (__builtin_expect(!chunk, 0)) return NULL;
    TkBuf* b = &chunk[idx & 1023U];
    if (__builtin_expect(!b->alive || b->gen != gen, 0)) return NULL;
    return b;
}

static TK_NOIPA int64_t tk_buf_alloc_slot(uint8_t* ptr, int64_t len, int64_t cap, size_t mmap_len) {
    TkMtBufTable* tbl = tk_mt_ensure_buf_tbl();
    uint32_t idx;
    uint32_t gen;
    TkBuf* b;
    if (tk_buf_free_len > 0U) {
        idx = tk_buf_free_list[--tk_buf_free_len];
        TkBuf* chunk = atomic_load_explicit(&tbl->chunks[idx >> 10], memory_order_relaxed);
        b = &chunk[idx & 1023U];
        gen = b->gen;
        if ((gen >> 20) != tk_tls_tid || (gen & 0xFFFFFU) == 0U) gen = tk_tls_tid_prefix;
    } else {
        uint32_t cur = atomic_load_explicit(&tbl->used, memory_order_relaxed);
        if (cur >= tbl->cap) {
            uint32_t cidx = cur >> 10;
            if (cidx >= 1024U) {
                fprintf(stderr, "tektite: buffer handle table exhausted\n");
                exit(1);
            }
            TkBuf* nchunk = (TkBuf*)calloc(1024U, sizeof(TkBuf));
            if (!nchunk) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
            atomic_store_explicit(&tbl->chunks[cidx], nchunk, memory_order_release);
            tbl->cap = (cidx + 1U) << 10;
        }
        idx = cur;
        gen = tk_tls_init_gen();
        TkBuf* chunk = atomic_load_explicit(&tbl->chunks[idx >> 10], memory_order_relaxed);
        b = &chunk[idx & 1023U];
        b->ptr = ptr;
        b->len = len;
        b->cap = cap;
        b->mmap_len = mmap_len;
        b->gen = gen;
        b->alive = 1;
        atomic_store_explicit(&tbl->used, cur + 1U, memory_order_release);
        tk_c11_live_handles++;
        return (int64_t)((((uint64_t)gen) << 32) | (uint64_t)idx);
    }
    b->ptr = ptr;
    b->len = len;
    b->cap = cap;
    b->mmap_len = mmap_len;
    b->gen = gen;
    b->alive = 1;
    tk_c11_live_handles++;
    return (int64_t)((((uint64_t)gen) << 32) | (uint64_t)idx);
}

TK_INLINE TkArr* tk_arr_lookup(int64_t h) {
    uint64_t uh = (uint64_t)h;
    uint32_t idx = (uint32_t)(uh & 0xFFFFFFFFULL);
    uint32_t gen = (uint32_t)(uh >> 32);
    uint32_t owner_tid = gen >> 20;
    if (__builtin_expect(idx == 0U || owner_tid == 0U || owner_tid >= 4096U, 0)) return NULL;
    TkMtArrTable* tbl = __builtin_expect(owner_tid == tk_tls_tid && tk_tls_arr_tbl != NULL, 1)
        ? tk_tls_arr_tbl
        : atomic_load_explicit(&tk_mt_arr_tables[owner_tid], memory_order_acquire);
    if (__builtin_expect(!tbl || idx >= atomic_load_explicit(&tbl->used, memory_order_acquire), 0)) return NULL;
    uint32_t cidx = idx >> 10;
    if (__builtin_expect(cidx >= 1024U, 0)) return NULL;
    TkArr* chunk = atomic_load_explicit(&tbl->chunks[cidx], memory_order_acquire);
    if (__builtin_expect(!chunk, 0)) return NULL;
    TkArr* a = &chunk[idx & 1023U];
    if (__builtin_expect(!a->alive || a->gen != gen, 0)) return NULL;
    return a;
}

static TK_NOIPA int64_t tk_arr_alloc_slot(int64_t* ptr, int64_t len, int64_t cap) {
    TkMtArrTable* tbl = tk_mt_ensure_arr_tbl();
    uint32_t idx;
    uint32_t gen;
    TkArr* a;
    if (tk_arr_free_len > 0U) {
        idx = tk_arr_free_list[--tk_arr_free_len];
        TkArr* chunk = atomic_load_explicit(&tbl->chunks[idx >> 10], memory_order_relaxed);
        a = &chunk[idx & 1023U];
        gen = a->gen;
        if ((gen >> 20) != tk_tls_tid || (gen & 0xFFFFFU) == 0U) gen = tk_tls_tid_prefix;
    } else {
        uint32_t cur = atomic_load_explicit(&tbl->used, memory_order_relaxed);
        if (cur >= tbl->cap) {
            uint32_t cidx = cur >> 10;
            if (cidx >= 1024U) {
                fprintf(stderr, "tektite: array handle table exhausted\n");
                exit(1);
            }
            TkArr* nchunk = (TkArr*)calloc(1024U, sizeof(TkArr));
            if (!nchunk) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
            atomic_store_explicit(&tbl->chunks[cidx], nchunk, memory_order_release);
            tbl->cap = (cidx + 1U) << 10;
        }
        idx = cur;
        gen = tk_tls_init_gen();
        TkArr* chunk = atomic_load_explicit(&tbl->chunks[idx >> 10], memory_order_relaxed);
        a = &chunk[idx & 1023U];
        a->ptr = ptr;
        a->len = len;
        a->cap = cap;
        a->mmap_len = 0;
        a->gen = gen;
        a->alive = 1;
        atomic_store_explicit(&tbl->used, cur + 1U, memory_order_release);
        tk_c11_live_handles++;
        return (int64_t)((((uint64_t)gen) << 32) | (uint64_t)idx);
    }
    a->ptr = ptr;
    a->len = len;
    a->cap = cap;
    a->mmap_len = 0;
    a->gen = gen;
    a->alive = 1;
    tk_c11_live_handles++;
    return (int64_t)((((uint64_t)gen) << 32) | (uint64_t)idx);
}
#else
static inline uint32_t tk_tls_init_gen(void) { return 1U; }

static TK_TLS TkBuf* tk_buf_slots = NULL;
static TK_TLS uint32_t tk_buf_slot_cap = 0;
static TK_TLS uint32_t tk_buf_slot_used = 1;
static TK_TLS uint32_t* tk_buf_free_list = NULL;
static TK_TLS uint32_t tk_buf_free_len = 0;
static TK_TLS uint32_t tk_buf_free_cap = 0;

static TK_TLS TkArr* tk_arr_slots = NULL;
static TK_TLS uint32_t tk_arr_slot_cap = 0;
static TK_TLS uint32_t tk_arr_slot_used = 1;
static TK_TLS uint32_t* tk_arr_free_list = NULL;
static TK_TLS uint32_t tk_arr_free_len = 0;
static TK_TLS uint32_t tk_arr_free_cap = 0;

TK_INLINE TkBuf* tk_buf_lookup(int64_t h) {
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
    if (tk_buf_free_len > 0) {
        idx = tk_buf_free_list[--tk_buf_free_len];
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

TK_INLINE TkArr* tk_arr_lookup(int64_t h) {
    uint64_t uh = (uint64_t)h;
    uint32_t idx = (uint32_t)(uh & 0xFFFFFFFFULL);
    uint32_t gen = (uint32_t)(uh >> 32);
    if (__builtin_expect(idx == 0 || idx >= tk_arr_slot_used || !tk_arr_slots, 0)) return NULL;
    TkArr* a = &tk_arr_slots[idx];
    if (__builtin_expect(!a->alive || a->gen != gen, 0)) return NULL;
    return a;
}

static TK_NOIPA int64_t tk_arr_alloc_slot(int64_t* ptr, int64_t len, int64_t cap) {
    uint32_t idx;
    uint32_t gen;
    if (tk_arr_free_len > 0) {
        idx = tk_arr_free_list[--tk_arr_free_len];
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
        }
        idx = tk_arr_slot_used++;
        gen = tk_tls_init_gen();
    }
    TkArr* a = &tk_arr_slots[idx];
    a->ptr = ptr;
    a->len = len;
    a->cap = cap;
    a->mmap_len = 0;
    a->gen = gen;
    a->alive = 1;
    tk_c11_live_handles++;
    return (int64_t)((((uint64_t)gen) << 32) | (uint64_t)idx);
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
#ifndef _WIN32
    if (b->mmap_len > 0) {
        size_t nmlen = 0;
        uint8_t* np = (uint8_t*)tk_huge_mmap((size_t)cap, &nmlen);
        if (!np) np = (uint8_t*)malloc((size_t)cap);
        if (!np) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
        if (b->len > 0) memcpy(np, b->ptr, (size_t)b->len);
        munmap(b->ptr, b->mmap_len);
        b->ptr = np;
        b->cap = cap;
        b->mmap_len = nmlen;
        b->alive = (nmlen > 0 && b->len == 0) ? 2U : 1U;
        return;
    }
#endif
    uint8_t* np = (uint8_t*)realloc(b->ptr, (size_t)cap);
    if (!np) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    b->ptr = np;
    b->cap = cap;
    b->alive = 1U;
}

static TK_NOIPA int64_t tk_buf_new(int64_t cap) {
    if (cap > (1LL << 38)) { fprintf(stderr, "tektite: buffer allocation limit exceeded\n"); exit(1); }
    int64_t c = cap > 16 ? cap : 16;
    size_t mlen = 0;
    uint8_t* p = (uint8_t*)tk_huge_mmap((size_t)c, &mlen);
    if (!p) {
        p = (c >= 131072) ? (uint8_t*)calloc(1, (size_t)c) : (uint8_t*)malloc((size_t)c);
    }
    if (!p) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    int64_t h = tk_buf_alloc_slot(p, 0, c, mlen);
    if (c >= 131072 || mlen > 0) {
        TkBuf* b = tk_buf_lookup(h);
        if (b) b->alive = 2;
    }
    return h;
}

static TK_NOINLINE int64_t tk_buf_free(int64_t h) {
    TkBuf* b = tk_buf_lookup(h);
    if (b) {
#ifndef _WIN32
        if (b->mmap_len > 0) {
            munmap(b->ptr, b->mmap_len);
        } else {
            free(b->ptr);
        }
#else
        free(b->ptr);
#endif
        b->ptr = NULL;
        b->len = 0;
        b->cap = 0;
        b->mmap_len = 0;
        b->alive = 0;
#ifdef TK_MT
        uint32_t owner_tid = (uint32_t)((uint64_t)h >> 52);
        uint32_t next_seq = ((b->gen + 1U) & 0xFFFFFU);
        if (next_seq == 0U) next_seq = 1U;
        b->gen = (owner_tid << 20) | next_seq;
        tk_c11_live_handles--;
        if (owner_tid == tk_tls_tid) {
            uint32_t idx = (uint32_t)((uint64_t)h & 0xFFFFFFFFULL);
            if (tk_buf_free_len >= tk_buf_free_cap) {
                uint32_t ncap = tk_buf_free_cap ? (tk_buf_free_cap * 2U) : 256U;
                uint32_t* nf = (uint32_t*)realloc(tk_buf_free_list, (size_t)ncap * sizeof(uint32_t));
                if (nf) { tk_buf_free_list = nf; tk_buf_free_cap = ncap; }
            }
            if (tk_buf_free_len < tk_buf_free_cap) tk_buf_free_list[tk_buf_free_len++] = idx;
        }
#else
        b->gen = (b->gen + 1U) ? (b->gen + 1U) : 1U;
        tk_c11_live_handles--;
        uint32_t idx = (uint32_t)((uint64_t)h & 0xFFFFFFFFULL);
        if (tk_buf_free_len >= tk_buf_free_cap) {
            uint32_t ncap = tk_buf_free_cap ? (tk_buf_free_cap * 2U) : 256U;
            uint32_t* nf = (uint32_t*)realloc(tk_buf_free_list, (size_t)ncap * sizeof(uint32_t));
            if (nf) { tk_buf_free_list = nf; tk_buf_free_cap = ncap; }
        }
        if (tk_buf_free_len < tk_buf_free_cap) tk_buf_free_list[tk_buf_free_len++] = idx;
#endif
    }
    return 0;
}

static inline int64_t tk_buf_len(int64_t h) {
    TkBuf* b = tk_buf_lookup(h);
    return b ? b->len : 0;
}

static inline TkSlice tk_buf_as_slice(int64_t h) {
    TkBuf* b = tk_buf_lookup(h);
    return b ? (TkSlice){ b->ptr, b->len } : (TkSlice){ NULL, 0 };
}

TK_INLINE int64_t tk_buf_get(int64_t h, int64_t idx) {
    TkBuf* b = tk_buf_lookup(h);
    if (__builtin_expect(b && (uint64_t)idx < (uint64_t)b->len, 1)) {
        return (int64_t)b->ptr[idx];
    }
    return -1;
}

TK_INLINE int64_t tk_buf_set(int64_t h, int64_t idx, int64_t val) {
    TkBuf* b = tk_buf_lookup(h);
    if (__builtin_expect(b && (uint64_t)idx < (uint64_t)b->len, 1)) {
        b->ptr[idx] = (uint8_t)val;
    }
    return 0;
}

TK_INLINE int64_t tk_buf_push(int64_t h, int64_t val) {
    TkBuf* b = tk_buf_lookup(h);
    if (__builtin_expect(!b, 0)) return 0;
    if (__builtin_expect(b->len >= b->cap, 0)) tk_buf_grow(b, b->len + 1);
    b->ptr[b->len++] = (uint8_t)val;
    return b->len;
}

static inline int64_t tk_buf_clear(int64_t h) {
    TkBuf* b = tk_buf_lookup(h);
    if (b) { b->len = 0; b->alive = 1; }
    return 0;
}

TK_INLINE int64_t tk_buf_resize(int64_t h, int64_t new_len) {
    TkBuf* b = tk_buf_lookup(h);
    if (__builtin_expect(!b, 0)) return 0;
    if (new_len < 0) new_len = 0;
    if (__builtin_expect(new_len > b->cap, 0)) { b->alive = 1; tk_buf_grow(b, new_len); }
    if (new_len > b->len) {
        if (b->alive == 2 && b->len == 0) {
            b->alive = 1;
        } else {
            memset(b->ptr + b->len, 0, (size_t)(new_len - b->len));
        }
    }
    b->alive = 1;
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

static TK_NOINLINE int64_t tk_buf_push_buf(int64_t dst_h, int64_t src_h, int64_t off, int64_t len) {
    TkBuf* dst = tk_buf_lookup(dst_h);
    TkBuf* src = tk_buf_lookup(src_h);
    if (!dst || !src) return 0;
    if (off < 0 || len <= 0 || off >= src->len) return dst->len;
    int64_t avail = src->len - off;
    int64_t n = len < avail ? len : avail;
    if (__builtin_expect(n > dst->cap - dst->len, 0)) tk_buf_grow(dst, dst->len + n);
    if (dst != src) {
        memcpy(dst->ptr + dst->len, src->ptr + off, (size_t)n);
    } else {
        memmove(dst->ptr + dst->len, src->ptr + off, (size_t)n);
    }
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
#endif
#endif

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

#ifdef TK_NEED_CRC32
#if defined(__PCLMUL__) && defined(__SSE4_1__)
#include <emmintrin.h>
#include <smmintrin.h>
#include <wmmintrin.h>
#define TK_HAS_PCLMUL_H 1
#endif
// --- Hardware PCLMULQDQ (64 B/iter, 15+ GB/s) + Portable Slice-by-8 IEEE 802.3 CRC32 ---
static uint32_t tk_crc32_s8[8][256];
#ifdef TK_MT
static _Atomic int tk_crc32_s8_state = 0;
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
static int tk_crc32_s8_ready = 0;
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

static inline int64_t tk_buf_cmp(int64_t ah, int64_t aoff, int64_t bh, int64_t boff, int64_t len) {
    TkBuf* a = tk_buf_lookup(ah);
    TkBuf* b = tk_buf_lookup(bh);
    if (!a || !b) return -1;
    if (len <= 0) return 0;
    if (aoff < 0 || boff < 0 || aoff > a->len || boff > b->len || len > a->len - aoff || len > b->len - boff) return -1;
    int r = memcmp(a->ptr + aoff, b->ptr + boff, (size_t)len);
    return r < 0 ? -1 : (r > 0 ? 1 : 0);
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
    const uint8_t* hp = h->ptr;
    const uint8_t* np = nd->ptr + nstart;
    uint8_t first = np[0];
    int64_t pos = hstart;
    int64_t limit = hend - nlen;
#if defined(TK_VEC_AVX512)
    if (nlen >= 2) {
        tk_v64i8 vf = tk_v64_splat(first);
        tk_v64i8 vl = tk_v64_splat(np[nlen - 1]);
        while (pos + 63 <= limit) {
            uint64_t m = tk_v64_cmpeq(hp + pos, vf)
                       & tk_v64_cmpeq(hp + pos + nlen - 1, vl);
            while (m) {
                int bit = __builtin_ctzll(m);
                if (nlen <= 2 || memcmp(hp + pos + bit + 1, np + 1, (size_t)(nlen - 2)) == 0) {
                    return pos + bit;
                }
                m &= m - 1;
            }
            pos += 64;
        }
    }
#elif defined(TK_VEC_AVX2)
    if (nlen >= 2) {
        tk_v32i8 vf = tk_v32_splat(first);
        tk_v32i8 vl = tk_v32_splat(np[nlen - 1]);
        while (pos + 31 <= limit) {
            uint32_t m = tk_v32_cmpeq(hp + pos, vf)
                       & tk_v32_cmpeq(hp + pos + nlen - 1, vl);
            while (m) {
                int bit = __builtin_ctz(m);
                if (nlen <= 2 || memcmp(hp + pos + bit + 1, np + 1, (size_t)(nlen - 2)) == 0) {
                    return pos + bit;
                }
                m &= m - 1;
            }
            pos += 32;
        }
    }
#endif
    while (pos <= limit) {
        const uint8_t* hit = (const uint8_t*)memchr(hp + pos, (int)first, (size_t)(limit - pos + 1));
        if (!hit) return -1;
        int64_t idx = (int64_t)(hit - hp);
        if (nlen == 1 || memcmp(hit + 1, np + 1, (size_t)(nlen - 1)) == 0) return idx;
        pos = idx + 1;
    }
    return -1;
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
    if (!b || off < 0 || len <= 0 || off >= b->len) return tk_rt_str_intern((const uint8_t*)"", 0);
    int64_t avail = b->len - off;
    int64_t n = len < avail ? len : avail;
    return tk_rt_str_intern(b->ptr + off, (size_t)n);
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
#ifndef _WIN32
    if (a->mmap_len > 0) {
        size_t nmlen = 0;
        int64_t* np = (int64_t*)tk_huge_mmap(nbytes, &nmlen);
        if (!np) np = (int64_t*)malloc(nbytes);
        if (!np) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
        if (a->len > 0) memcpy(np, a->ptr, (size_t)a->len * sizeof(int64_t));
        munmap(a->ptr, a->mmap_len);
        a->ptr = np;
        a->cap = cap;
        a->mmap_len = nmlen;
        return;
    }
#endif
    int64_t* np = (int64_t*)realloc(a->ptr, nbytes);
    if (!np) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    a->ptr = np;
    a->cap = cap;
}

static TK_NOIPA int64_t tk_arr_new(int64_t cap) {
    if (cap > (1LL << 34)) { fprintf(stderr, "tektite: array allocation limit exceeded\n"); exit(1); }
    int64_t c = cap > 16 ? cap : 16;
    size_t mlen = 0;
    int64_t* p = (int64_t*)tk_huge_mmap((size_t)c * sizeof(int64_t), &mlen);
    if (!p) p = (int64_t*)malloc((size_t)c * sizeof(int64_t));
    if (!p) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    int64_t h = tk_arr_alloc_slot(p, 0, c);
    if (mlen > 0) {
        TkArr* a = tk_arr_lookup(h);
        if (a) a->mmap_len = mlen;
    }
    return h;
}

static TK_NOINLINE int64_t tk_arr_free(int64_t h) {
    TkArr* a = tk_arr_lookup(h);
    if (a) {
#ifndef _WIN32
        if (a->mmap_len > 0) {
            munmap(a->ptr, a->mmap_len);
        } else {
            free(a->ptr);
        }
#else
        free(a->ptr);
#endif
        a->ptr = NULL;
        a->len = 0;
        a->cap = 0;
        a->mmap_len = 0;
        a->alive = 0;
#ifdef TK_MT
        uint32_t owner_tid = (uint32_t)((uint64_t)h >> 52);
        uint32_t next_seq = ((a->gen + 1U) & 0xFFFFFU);
        if (next_seq == 0U) next_seq = 1U;
        a->gen = (owner_tid << 20) | next_seq;
        tk_c11_live_handles--;
        if (owner_tid == tk_tls_tid) {
            uint32_t idx = (uint32_t)((uint64_t)h & 0xFFFFFFFFULL);
            if (tk_arr_free_len >= tk_arr_free_cap) {
                uint32_t ncap = tk_arr_free_cap ? (tk_arr_free_cap * 2U) : 256U;
                uint32_t* nf = (uint32_t*)realloc(tk_arr_free_list, (size_t)ncap * sizeof(uint32_t));
                if (nf) { tk_arr_free_list = nf; tk_arr_free_cap = ncap; }
            }
            if (tk_arr_free_len < tk_arr_free_cap) tk_arr_free_list[tk_arr_free_len++] = idx;
        }
#else
        a->gen = (a->gen + 1U) ? (a->gen + 1U) : 1U;
        tk_c11_live_handles--;
        uint32_t idx = (uint32_t)((uint64_t)h & 0xFFFFFFFFULL);
        if (tk_arr_free_len >= tk_arr_free_cap) {
            uint32_t ncap = tk_arr_free_cap ? (tk_arr_free_cap * 2U) : 256U;
            uint32_t* nf = (uint32_t*)realloc(tk_arr_free_list, (size_t)ncap * sizeof(uint32_t));
            if (nf) { tk_arr_free_list = nf; tk_arr_free_cap = ncap; }
        }
        if (tk_arr_free_len < tk_arr_free_cap) tk_arr_free_list[tk_arr_free_len++] = idx;
#endif
    }
    return 0;
}

static inline int64_t tk_arr_len(int64_t h) {
    TkArr* a = tk_arr_lookup(h);
    return a ? a->len : 0;
}

static inline TkSlice tk_arr_as_slice(int64_t h) {
    TkArr* a = tk_arr_lookup(h);
    return a ? (TkSlice){ (const uint8_t*)a->ptr, a->len } : (TkSlice){ NULL, 0 };
}

TK_INLINE int64_t tk_arr_get(int64_t h, int64_t idx) {
    TkArr* a = tk_arr_lookup(h);
    if (__builtin_expect(a && (uint64_t)idx < (uint64_t)a->len, 1)) return a->ptr[idx];
    return 0;
}

TK_INLINE int64_t tk_arr_set(int64_t h, int64_t idx, int64_t val) {
    TkArr* a = tk_arr_lookup(h);
    if (__builtin_expect(a && (uint64_t)idx < (uint64_t)a->len, 1)) a->ptr[idx] = val;
    return 0;
}

TK_INLINE int64_t tk_arr_push_ptr(TkArr* a, int64_t val) {
    if (__builtin_expect(!a, 0)) return 0;
    if (__builtin_expect(a->len >= a->cap, 0)) tk_arr_grow(a, a->len + 1);
    a->ptr[a->len++] = val;
    return a->len;
}

TK_INLINE int64_t tk_arr_push(int64_t h, int64_t val) {
    return tk_arr_push_ptr(tk_arr_lookup(h), val);
}

static TK_NOIPA int64_t tk_arr_resize(int64_t h, int64_t new_len) {
    TkArr* a = tk_arr_lookup(h);
    if (!a) return 0;
    if (new_len < 0) new_len = 0;
    if (new_len > a->cap) tk_arr_grow(a, new_len);
    if (new_len > a->len) memset(a->ptr + a->len, 0, (size_t)(new_len - a->len) * sizeof(int64_t));
    a->len = new_len;
    return new_len;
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
#else
    return mkdir(pbuf, (mode_t)(mode & 07777)) == 0 ? 1 : 0;
#endif
}
#endif

static inline int64_t tk_fs_is_tty_fd(int64_t fd) {
    if (fd < 0 || fd > 2147483647LL) return 0;
#ifdef _WIN32
    return _isatty((int)fd) ? 1 : 0;
#else
    return isatty((int)fd) ? 1 : 0;
#endif
}

#ifdef TK_NEED_NET
#ifdef _WIN32
static TK_NOINLINE int64_t tk_net_tcp_set_timeout(int64_t fd, int64_t timeout_ms) {
    if (fd < 0) return 0;
    DWORD ms = timeout_ms > 0 ? (DWORD)(timeout_ms > 2147483647LL ? 2147483647LL : timeout_ms) : 0;
    (void)setsockopt((SOCKET)fd, SOL_SOCKET, SO_RCVTIMEO, (const char*)&ms, (int)sizeof(ms));
    (void)setsockopt((SOCKET)fd, SOL_SOCKET, SO_SNDTIMEO, (const char*)&ms, (int)sizeof(ms));
    return 1;
}

#ifdef TK_HAS_RT_DROP
static TK_NOINLINE int64_t tk_net_unix_connect(int64_t path_id, int64_t timeout_ms) {
    (void)path_id;
    (void)timeout_ms;
    return -1;
}

static TK_NOINLINE int64_t tk_net_tcp_connect(int64_t host_id, int64_t port, int64_t timeout_ms) {
    tk_wsa_init();
    char hbuf[512];
    int64_t hlen = tk_rt_str_copy_to_buf(host_id, (uint8_t*)hbuf, (int64_t)sizeof(hbuf) - 1);
    if (hlen <= 0 || hlen >= (int64_t)sizeof(hbuf) || port <= 0 || port > 65535) return -1;
    if (memchr(hbuf, 0, (size_t)hlen) != NULL) return -1;
    hbuf[hlen] = '\0';
    char pbuf[16];
    snprintf(pbuf, sizeof(pbuf), "%lld", (long long)port);
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo* res = NULL;
    if (getaddrinfo(hbuf, pbuf, &hints, &res) != 0 || !res) return -1;
    int64_t fd = -1;
    for (struct addrinfo* rp = res; rp; rp = rp->ai_next) {
        SOCKET s = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (s == INVALID_SOCKET) continue;
        u_long nb = 1;
        if (timeout_ms > 0) (void)ioctlsocket(s, FIONBIO, &nb);
        int rc = connect(s, rp->ai_addr, (int)rp->ai_addrlen);
        if (rc == 0) {
            nb = 0;
            if (timeout_ms > 0) (void)ioctlsocket(s, FIONBIO, &nb);
            fd = (int64_t)s;
            break;
        }
        int werr = WSAGetLastError();
        if ((werr == WSAEWOULDBLOCK || werr == WSAEINPROGRESS) && timeout_ms > 0) {
            INT tms = timeout_ms > 2147483647LL ? 2147483647 : (INT)timeout_ms;
            WSAPOLLFD pfd;
            pfd.fd = s;
            pfd.events = POLLOUT;
            pfd.revents = 0;
            if (WSAPoll(&pfd, 1, tms) > 0) {
                int err = 0;
                int elen = (int)sizeof(err);
                if (getsockopt(s, SOL_SOCKET, SO_ERROR, (char*)&err, &elen) == 0 && err == 0) {
                    nb = 0;
                    (void)ioctlsocket(s, FIONBIO, &nb);
                    fd = (int64_t)s;
                    break;
                }
            }
        }
        closesocket(s);
    }
    freeaddrinfo(res);
    if (fd >= 0 && timeout_ms > 0) tk_net_tcp_set_timeout(fd, timeout_ms);
    return fd;
}

static TK_NOINLINE int64_t tk_net_tcp_listen(int64_t host_id, int64_t port, int64_t backlog) {
    tk_wsa_init();
    char hbuf[512];
    int64_t hlen = tk_rt_str_copy_to_buf(host_id, (uint8_t*)hbuf, (int64_t)sizeof(hbuf) - 1);
    if (hlen < 0 || hlen >= (int64_t)sizeof(hbuf) || port < 0 || port > 65535) return -1;
    if (hlen > 0 && memchr(hbuf, 0, (size_t)hlen) != NULL) return -1;
    hbuf[hlen] = '\0';
    int bl = backlog <= 0 ? 128 : (backlog > 65535 ? 65535 : (int)backlog);
    char pbuf[16];
    snprintf(pbuf, sizeof(pbuf), "%lld", (long long)port);
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;
    struct addrinfo* res = NULL;
    if (getaddrinfo(hlen > 0 ? hbuf : NULL, pbuf, &hints, &res) != 0 || !res) return -1;
    int64_t fd = -1;
    for (struct addrinfo* rp = res; rp; rp = rp->ai_next) {
        SOCKET s = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (s == INVALID_SOCKET) continue;
        int one = 1;
        (void)setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char*)&one, (int)sizeof(one));
        if (bind(s, rp->ai_addr, (int)rp->ai_addrlen) == 0 && listen(s, bl) == 0) {
            fd = (int64_t)s;
            break;
        }
        closesocket(s);
    }
    freeaddrinfo(res);
    return fd;
}
#endif

static TK_NOINLINE int64_t tk_net_tcp_accept(int64_t listen_fd, int64_t timeout_ms) {
    if (listen_fd < 0) return -1;
    if (timeout_ms > 0) {
        INT tms = timeout_ms > 2147483647LL ? 2147483647 : (INT)timeout_ms;
        WSAPOLLFD pfd;
        pfd.fd = (SOCKET)listen_fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        if (WSAPoll(&pfd, 1, tms) <= 0) return -1;
    }
    SOCKET c = accept((SOCKET)listen_fd, NULL, NULL);
    if (c != INVALID_SOCKET) {
        BOOL one = TRUE;
        (void)setsockopt(c, IPPROTO_TCP, TCP_NODELAY, (const char*)&one, sizeof(one));
    }
    return c == INVALID_SOCKET ? -1 : (int64_t)c;
}

static TK_NOINLINE int64_t tk_net_read_buf(int64_t fd, int64_t buf_h, int64_t max_bytes) {
    if (fd < 0 || max_bytes <= 0 || max_bytes > (64LL << 20)) return -1;
    TkBuf* b = tk_buf_lookup(buf_h);
    if (!b) return -1;
    if (max_bytes > b->cap - b->len) tk_buf_grow(b, b->len + max_bytes);
    int n = recv((SOCKET)fd, (char*)(b->ptr + b->len), (int)max_bytes, 0);
    if (n < 0) return -1;
    b->len += (int64_t)n;
    return (int64_t)n;
}

static TK_NOINLINE int64_t tk_net_write_buf(int64_t fd, int64_t buf_h, int64_t off, int64_t len) {
    if (fd < 0) return -1;
    TkBuf* b = tk_buf_lookup(buf_h);
    if (!b) return -1;
    if (off < 0 || len <= 0 || off >= b->len) return 0;
    int64_t avail = b->len - off;
    int64_t rem = len < avail ? len : avail;
    int64_t sent = 0;
    while (sent < rem) {
        int64_t chunk = rem - sent;
        if (chunk > (1LL << 30)) chunk = (1LL << 30);
        int n = send((SOCKET)fd, (const char*)(b->ptr + off + sent), (int)chunk, 0);
        if (n <= 0) return sent > 0 ? sent : -1;
        sent += (int64_t)n;
    }
    return sent;
}

static inline int64_t tk_net_close(int64_t fd) {
    if (fd >= 0) closesocket((SOCKET)fd);
    return 0;
}

static inline int64_t tk_net_shutdown_write(int64_t fd) {
    if (fd >= 0) (void)shutdown((SOCKET)fd, SD_SEND);
    return 0;
}

static inline int64_t tk_net_udp_socket(int64_t ipv6) {
    tk_wsa_init();
    SOCKET s = socket(ipv6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0);
    return s == INVALID_SOCKET ? -1 : (int64_t)s;
}

#ifdef TK_HAS_RT_DROP
static TK_NOINLINE int64_t tk_net_udp_bind(int64_t host_id, int64_t port) {
    tk_wsa_init();
    char hbuf[512];
    int64_t hlen = tk_rt_str_copy_to_buf(host_id, (uint8_t*)hbuf, (int64_t)sizeof(hbuf) - 1);
    if (hlen < 0 || hlen >= (int64_t)sizeof(hbuf) || port < 0 || port > 65535) return -1;
    if (hlen > 0 && memchr(hbuf, 0, (size_t)hlen) != NULL) return -1;
    hbuf[hlen] = '\0';
    char pbuf[16];
    snprintf(pbuf, sizeof(pbuf), "%lld", (long long)port);
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_flags = AI_PASSIVE;
    struct addrinfo* res = NULL;
    if (getaddrinfo(hlen > 0 ? hbuf : NULL, pbuf, &hints, &res) != 0 || !res) return -1;
    int64_t fd = -1;
    for (struct addrinfo* rp = res; rp; rp = rp->ai_next) {
        SOCKET s = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (s == INVALID_SOCKET) continue;
        int one = 1;
        (void)setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char*)&one, (int)sizeof(one));
        if (bind(s, rp->ai_addr, (int)rp->ai_addrlen) == 0) {
            fd = (int64_t)s;
            break;
        }
        closesocket(s);
    }
    freeaddrinfo(res);
    return fd;
}

static TK_NOINLINE int64_t tk_net_udp_send_to(int64_t fd, int64_t host_id, int64_t port, int64_t buf_h, int64_t off, int64_t len) {
    if (fd < 0 || port <= 0 || port > 65535) return -1;
    TkBuf* b = tk_buf_lookup(buf_h);
    if (!b || off < 0 || len < 0 || off > b->len || len > b->len - off || len > (64LL << 20)) return -1;
    char hbuf[512];
    int64_t hlen = tk_rt_str_copy_to_buf(host_id, (uint8_t*)hbuf, (int64_t)sizeof(hbuf) - 1);
    if (hlen <= 0 || hlen >= (int64_t)sizeof(hbuf)) return -1;
    if (memchr(hbuf, 0, (size_t)hlen) != NULL) return -1;
    hbuf[hlen] = '\0';
    char pbuf[16];
    snprintf(pbuf, sizeof(pbuf), "%lld", (long long)port);
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    struct addrinfo* res = NULL;
    if (getaddrinfo(hbuf, pbuf, &hints, &res) != 0 || !res) return -1;
    int n = sendto((SOCKET)fd, (const char*)(b->ptr + off), (int)len, 0, res->ai_addr, (int)res->ai_addrlen);
    freeaddrinfo(res);
    return (int64_t)n;
}
#endif

static TK_NOINLINE int64_t tk_net_udp_recv(int64_t fd, int64_t buf_h, int64_t max_bytes, int64_t timeout_ms) {
    if (fd < 0 || max_bytes <= 0 || max_bytes > (64LL << 20)) return -1;
    TkBuf* b = tk_buf_lookup(buf_h);
    if (!b) return -1;
    if (timeout_ms >= 0) {
        INT tms = timeout_ms > 2147483647LL ? 2147483647 : (INT)timeout_ms;
        WSAPOLLFD pfd;
        pfd.fd = (SOCKET)fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        if (WSAPoll(&pfd, 1, tms) <= 0) return -1;
    }
    if (max_bytes > b->cap - b->len) tk_buf_grow(b, b->len + max_bytes);
    int n = recvfrom((SOCKET)fd, (char*)(b->ptr + b->len), (int)max_bytes, 0, NULL, NULL);
    if (n < 0) return -1;
    b->len += (int64_t)n;
    return (int64_t)n;
}

static TK_NOINLINE int64_t tk_net_poll2(int64_t fd1, int64_t fd2, int64_t timeout_ms) {
    WSAPOLLFD pfds[2];
    pfds[0].fd = fd1 >= 0 ? (SOCKET)fd1 : INVALID_SOCKET;
    pfds[0].events = fd1 >= 0 ? POLLIN : 0;
    pfds[0].revents = 0;
    pfds[1].fd = fd2 >= 0 ? (SOCKET)fd2 : INVALID_SOCKET;
    pfds[1].events = fd2 >= 0 ? POLLIN : 0;
    pfds[1].revents = 0;
    INT tms = timeout_ms < 0 ? -1 : (timeout_ms > 2147483647LL ? 2147483647 : (INT)timeout_ms);
    int r = WSAPoll(pfds, 2, tms);
    if (r < 0) return -1;
    if (r == 0) return 0;
    int64_t mask = 0;
    if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) mask |= 1;
    if (pfds[1].revents & (POLLIN | POLLHUP | POLLERR)) mask |= 2;
    return mask;
}

static TK_NOINLINE int64_t tk_net_peer_ip(int64_t fd) {
    char ipbuf[INET6_ADDRSTRLEN];
    ipbuf[0] = '-'; ipbuf[1] = '\0';
    if (fd >= 0) {
        struct sockaddr_storage ss;
        int slen = (int)sizeof(ss);
        if (getpeername((SOCKET)fd, (struct sockaddr*)&ss, &slen) == 0) {
            if (ss.ss_family == AF_INET) {
                inet_ntop(AF_INET, &((struct sockaddr_in*)&ss)->sin_addr, ipbuf, sizeof(ipbuf));
            } else if (ss.ss_family == AF_INET6) {
                inet_ntop(AF_INET6, &((struct sockaddr_in6*)&ss)->sin6_addr, ipbuf, sizeof(ipbuf));
            }
        }
    }
    size_t n = strlen(ipbuf);
#ifdef TK_NATIVE_STR
    return tk_cstr_new_utf8((const uint8_t*)ipbuf, (int64_t)n);
#elif defined(TK_HAS_RT_DROP)
    return tk_rt_str_intern((const uint8_t*)ipbuf, n);
#else
    return 0;
#endif
}

static inline int64_t tk_net_socket_fd(int64_t fd) {
    return fd >= 0 ? fd : -1;
}

static TK_NOINLINE int64_t tk_net_tcp_port(int64_t fd) {
    if (fd < 0) return -1;
    struct sockaddr_storage ss;
    int slen = (int)sizeof(ss);
    if (getsockname((SOCKET)fd, (struct sockaddr*)&ss, &slen) != 0) return -1;
    if (ss.ss_family == AF_INET) {
        return (int64_t)ntohs(((struct sockaddr_in*)&ss)->sin_port);
    } else if (ss.ss_family == AF_INET6) {
        return (int64_t)ntohs(((struct sockaddr_in6*)&ss)->sin6_port);
    }
    return -1;
}
#else
static TK_NOINLINE int64_t tk_net_tcp_set_timeout(int64_t fd, int64_t timeout_ms) {
    if (fd < 0 || fd > 2147483647LL) return 0;
    int64_t clamped = timeout_ms <= 0 ? 0 : (timeout_ms > 31536000000LL ? 31536000000LL : timeout_ms);
    struct timeval tv;
    tv.tv_sec = (time_t)(clamped / 1000);
    tv.tv_usec = (suseconds_t)((clamped % 1000) * 1000);
    (void)setsockopt((int)fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt((int)fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    return 1;
}

#ifdef TK_HAS_RT_DROP
static TK_NOINLINE int64_t tk_net_unix_connect(int64_t path_id, int64_t timeout_ms) {
    struct sockaddr_un su;
    memset(&su, 0, sizeof(su));
    int64_t max_p = (int64_t)sizeof(su.sun_path) - 1;
    int64_t plen = tk_rt_str_copy_to_buf(path_id, (uint8_t*)su.sun_path, max_p);
    if (plen <= 0 || plen > max_p) return -1;
    if (memchr(su.sun_path, 0, (size_t)plen) != NULL) return -1;
    su.sun_path[plen] = '\0';
    su.sun_family = AF_UNIX;
#ifdef SOCK_CLOEXEC
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
#else
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd >= 0) (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
#endif
    if (fd < 0) return -1;
    if (timeout_ms > 0) tk_net_tcp_set_timeout((int64_t)fd, timeout_ms);
    if (connect(fd, (struct sockaddr*)&su, (socklen_t)sizeof(su)) != 0) {
        close(fd);
        return -1;
    }
    return (int64_t)fd;
}

static TK_NOINLINE int64_t tk_net_tcp_connect(int64_t host_id, int64_t port, int64_t timeout_ms) {
    char hbuf[512];
    int64_t hlen = tk_rt_str_copy_to_buf(host_id, (uint8_t*)hbuf, (int64_t)sizeof(hbuf) - 1);
    if (hlen <= 0 || hlen >= (int64_t)sizeof(hbuf) || port <= 0 || port > 65535) return -1;
    if (memchr(hbuf, 0, (size_t)hlen) != NULL) return -1;
    hbuf[hlen] = '\0';
    char pbuf[16];
    snprintf(pbuf, sizeof(pbuf), "%lld", (long long)port);
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo* res = NULL;
    if (getaddrinfo(hbuf, pbuf, &hints, &res) != 0 || !res) return -1;
    int fd = -1;
    for (struct addrinfo* rp = res; rp; rp = rp->ai_next) {
        int s = tk_socket_cloexec(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (s < 0) continue;
        int flags = fcntl(s, F_GETFL, 0);
        if (timeout_ms > 0 && flags >= 0) (void)fcntl(s, F_SETFL, flags | O_NONBLOCK);
        int rc = connect(s, rp->ai_addr, rp->ai_addrlen);
        if (rc == 0) {
            if (timeout_ms > 0 && flags >= 0) (void)fcntl(s, F_SETFL, flags);
            fd = s;
            break;
        }
        if (errno == EINPROGRESS && timeout_ms > 0) {
            int tms = timeout_ms > 2147483647LL ? 2147483647 : (int)timeout_ms;
            struct pollfd pfd;
            pfd.fd = s;
            pfd.events = POLLOUT;
            pfd.revents = 0;
            if (poll(&pfd, 1, tms) > 0) {
                int err = 0;
                socklen_t elen = sizeof(err);
                if (getsockopt(s, SOL_SOCKET, SO_ERROR, &err, &elen) == 0 && err == 0) {
                    if (flags >= 0) (void)fcntl(s, F_SETFL, flags);
                    fd = s;
                    break;
                }
            }
        }
        close(s);
    }
    freeaddrinfo(res);
    if (fd >= 0) {
        int nodelay = 1;
        (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
#ifdef TCP_QUICKACK
        (void)setsockopt(fd, IPPROTO_TCP, TCP_QUICKACK, &nodelay, sizeof(nodelay));
#endif
        if (timeout_ms > 0) tk_net_tcp_set_timeout(fd, timeout_ms);
    }
    return (int64_t)fd;
}

static TK_NOINLINE int64_t tk_net_tcp_listen(int64_t host_id, int64_t port, int64_t backlog) {
    char hbuf[512];
    int64_t hlen = tk_rt_str_copy_to_buf(host_id, (uint8_t*)hbuf, (int64_t)sizeof(hbuf) - 1);
    if (hlen < 0 || hlen >= (int64_t)sizeof(hbuf) || port < 0 || port > 65535) return -1;
    if (hlen > 0 && memchr(hbuf, 0, (size_t)hlen) != NULL) return -1;
    hbuf[hlen] = '\0';
    int bl = backlog <= 0 ? 128 : (backlog > 65535 ? 65535 : (int)backlog);
    char pbuf[16];
    snprintf(pbuf, sizeof(pbuf), "%lld", (long long)port);
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;
    struct addrinfo* res = NULL;
    if (getaddrinfo(hlen > 0 ? hbuf : NULL, pbuf, &hints, &res) != 0 || !res) return -1;
    int fd = -1;
    for (struct addrinfo* rp = res; rp; rp = rp->ai_next) {
        int s = tk_socket_cloexec(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (s < 0) continue;
        int one = 1;
        (void)setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        if (bind(s, rp->ai_addr, rp->ai_addrlen) == 0 && listen(s, bl) == 0) {
            fd = s;
            break;
        }
        close(s);
    }
    freeaddrinfo(res);
    return (int64_t)fd;
}
#endif

static TK_NOINLINE int64_t tk_net_tcp_accept(int64_t listen_fd, int64_t timeout_ms) {
    if (listen_fd < 0 || listen_fd > 2147483647LL) return -1;
    if (timeout_ms > 0) {
        int tms = timeout_ms > 2147483647LL ? 2147483647 : (int)timeout_ms;
        struct pollfd pfd;
        pfd.fd = (int)listen_fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        if (poll(&pfd, 1, tms) <= 0) return -1;
    }
    int c = accept((int)listen_fd, NULL, NULL);
    if (c >= 0) {
        (void)fcntl(c, F_SETFD, FD_CLOEXEC);
        int nodelay = 1;
        (void)setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
#ifdef TCP_QUICKACK
        (void)setsockopt(c, IPPROTO_TCP, TCP_QUICKACK, &nodelay, sizeof(nodelay));
#endif
#ifdef SO_NOSIGPIPE
        int one = 1;
        (void)setsockopt(c, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    }
    return (int64_t)c;
}

static TK_TLS uint64_t tk_net_hot_ns = 0;

static inline uint64_t tk_net_mono_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static inline void tk_net_cpu_pause(void) {
#if defined(__x86_64__) || defined(__i386__)
    __asm__ __volatile__("pause" ::: "memory");
#elif defined(__aarch64__) || defined(__arm__)
    __asm__ __volatile__("yield" ::: "memory");
#endif
}

static TK_NOINLINE int64_t tk_net_read_buf(int64_t fd, int64_t buf_h, int64_t max_bytes) {
    if (fd < 0 || fd > 2147483647LL || max_bytes <= 0 || max_bytes > (64LL << 20)) return -1;
    TkBuf* b = tk_buf_lookup(buf_h);
    if (!b) return -1;
    if (max_bytes > b->cap - b->len) tk_buf_grow(b, b->len + max_bytes);
    uint8_t* dst = b->ptr + b->len;
#ifdef MSG_DONTWAIT
    ssize_t nb = recv((int)fd, dst, (size_t)max_bytes, MSG_DONTWAIT);
    if (nb >= 0) {
        b->len += (int64_t)nb;
        if (nb > 0) tk_net_hot_ns = tk_net_mono_ns();
        return (int64_t)nb;
    }
    if ((errno == EAGAIN || errno == EWOULDBLOCK) && tk_net_hot_ns != 0) {
        uint64_t t0 = tk_net_mono_ns();
        if (t0 >= tk_net_hot_ns && (t0 - tk_net_hot_ns) < 5000000ULL) {
            for (int iter = 0; iter < 512; iter++) {
                for (int p = 0; p < 16; p++) tk_net_cpu_pause();
                nb = recv((int)fd, dst, (size_t)max_bytes, MSG_DONTWAIT);
                if (nb >= 0) {
                    b->len += (int64_t)nb;
                    if (nb > 0) tk_net_hot_ns = tk_net_mono_ns();
                    return (int64_t)nb;
                }
                if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                    if (errno == ENOTSOCK) break;
                    return -1;
                }
                if ((iter & 7) == 7 && (tk_net_mono_ns() - t0) >= 40000ULL) break;
            }
        }
    }
#endif
    ssize_t n;
    do { n = read((int)fd, dst, (size_t)max_bytes); } while (n < 0 && errno == EINTR);
    if (n < 0) return -1;
    b->len += (int64_t)n;
    if (n > 0) tk_net_hot_ns = tk_net_mono_ns();
    return (int64_t)n;
}

static TK_NOINLINE int64_t tk_net_write_buf(int64_t fd, int64_t buf_h, int64_t off, int64_t len) {
    if (fd < 0 || fd > 2147483647LL) return -1;
    TkBuf* b = tk_buf_lookup(buf_h);
    if (!b) return -1;
    if (off < 0 || len <= 0 || off >= b->len) return 0;
    int64_t avail = b->len - off;
    int64_t rem = len < avail ? len : avail;
    int64_t sent = 0;
    while (sent < rem) {
        int64_t chunk = rem - sent;
        if (chunk > (1LL << 30)) chunk = (1LL << 30);
#ifdef MSG_NOSIGNAL
        ssize_t n = send((int)fd, b->ptr + off + sent, (size_t)chunk, MSG_NOSIGNAL);
        if (n < 0 && errno == ENOTSOCK) {
            n = write((int)fd, b->ptr + off + sent, (size_t)chunk);
        }
#else
        ssize_t n = write((int)fd, b->ptr + off + sent, (size_t)chunk);
#endif
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return sent > 0 ? sent : -1;
        sent += (int64_t)n;
    }
    if (sent > 0) tk_net_hot_ns = tk_net_mono_ns();
    return sent;
}

static inline int64_t tk_net_close(int64_t fd) {
    if (fd > 2 && fd <= 2147483647LL) close((int)fd);
    return 0;
}

static inline int64_t tk_net_shutdown_write(int64_t fd) {
    if (fd > 2 && fd <= 2147483647LL) (void)shutdown((int)fd, SHUT_WR);
    return 0;
}

static inline int64_t tk_net_udp_socket(int64_t ipv6) {
    int s = tk_socket_cloexec(ipv6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0);
    return (int64_t)s;
}

#ifdef TK_HAS_RT_DROP
static TK_NOINLINE int64_t tk_net_udp_bind(int64_t host_id, int64_t port) {
    char hbuf[512];
    int64_t hlen = tk_rt_str_copy_to_buf(host_id, (uint8_t*)hbuf, (int64_t)sizeof(hbuf) - 1);
    if (hlen < 0 || hlen >= (int64_t)sizeof(hbuf) || port < 0 || port > 65535) return -1;
    if (hlen > 0 && memchr(hbuf, 0, (size_t)hlen) != NULL) return -1;
    hbuf[hlen] = '\0';
    char pbuf[16];
    snprintf(pbuf, sizeof(pbuf), "%lld", (long long)port);
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_flags = AI_PASSIVE;
    struct addrinfo* res = NULL;
    if (getaddrinfo(hlen > 0 ? hbuf : NULL, pbuf, &hints, &res) != 0 || !res) return -1;
    int fd = -1;
    for (struct addrinfo* rp = res; rp; rp = rp->ai_next) {
        int s = tk_socket_cloexec(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (s < 0) continue;
        int one = 1;
        (void)setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        if (bind(s, rp->ai_addr, rp->ai_addrlen) == 0) {
            fd = s;
            break;
        }
        close(s);
    }
    freeaddrinfo(res);
    return (int64_t)fd;
}

static TK_NOINLINE int64_t tk_net_udp_send_to(int64_t fd, int64_t host_id, int64_t port, int64_t buf_h, int64_t off, int64_t len) {
    if (fd < 0 || fd > 2147483647LL || port <= 0 || port > 65535) return -1;
    TkBuf* b = tk_buf_lookup(buf_h);
    if (!b || off < 0 || len < 0 || off > b->len || len > b->len - off) return -1;
    char hbuf[512];
    int64_t hlen = tk_rt_str_copy_to_buf(host_id, (uint8_t*)hbuf, (int64_t)sizeof(hbuf) - 1);
    if (hlen <= 0 || hlen >= (int64_t)sizeof(hbuf)) return -1;
    if (memchr(hbuf, 0, (size_t)hlen) != NULL) return -1;
    hbuf[hlen] = '\0';
    char pbuf[16];
    snprintf(pbuf, sizeof(pbuf), "%lld", (long long)port);
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    struct addrinfo* res = NULL;
    if (getaddrinfo(hbuf, pbuf, &hints, &res) != 0 || !res) return -1;
    ssize_t n;
    int sflags = 0;
#ifdef MSG_NOSIGNAL
    sflags = MSG_NOSIGNAL;
#endif
    do { n = sendto((int)fd, b->ptr + off, (size_t)len, sflags, res->ai_addr, res->ai_addrlen); } while (n < 0 && errno == EINTR);
    freeaddrinfo(res);
    return (int64_t)n;
}
#endif

static TK_NOINLINE int64_t tk_net_udp_recv(int64_t fd, int64_t buf_h, int64_t max_bytes, int64_t timeout_ms) {
    if (fd < 0 || fd > 2147483647LL || max_bytes <= 0 || max_bytes > (64LL << 20)) return -1;
    TkBuf* b = tk_buf_lookup(buf_h);
    if (!b) return -1;
    if (timeout_ms >= 0) {
        int tms = timeout_ms > 2147483647LL ? 2147483647 : (int)timeout_ms;
        struct pollfd pfd;
        pfd.fd = (int)fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        if (poll(&pfd, 1, tms) <= 0) return -1;
    }
    if (max_bytes > b->cap - b->len) tk_buf_grow(b, b->len + max_bytes);
    ssize_t n;
    do { n = recvfrom((int)fd, b->ptr + b->len, (size_t)max_bytes, 0, NULL, NULL); } while (n < 0 && errno == EINTR);
    if (n < 0) return -1;
    b->len += (int64_t)n;
    return (int64_t)n;
}

static TK_NOINLINE int64_t tk_net_poll2(int64_t fd1, int64_t fd2, int64_t timeout_ms) {
    struct pollfd pfds[2];
    int ok1 = (fd1 >= 0 && fd1 <= 2147483647LL);
    int ok2 = (fd2 >= 0 && fd2 <= 2147483647LL);
    pfds[0].fd = ok1 ? (int)fd1 : -1;
    pfds[0].events = ok1 ? POLLIN : 0;
    pfds[0].revents = 0;
    pfds[1].fd = ok2 ? (int)fd2 : -1;
    pfds[1].events = ok2 ? POLLIN : 0;
    pfds[1].revents = 0;
    int tms = timeout_ms < 0 ? -1 : (timeout_ms > 2147483647LL ? 2147483647 : (int)timeout_ms);
    int r = poll(pfds, 2, tms);
    if (r < 0) return -1;
    if (r == 0) return 0;
    int64_t mask = 0;
    if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) mask |= 1;
    if (pfds[1].revents & (POLLIN | POLLHUP | POLLERR)) mask |= 2;
    return mask;
}

static TK_NOINLINE int64_t tk_net_peer_ip(int64_t fd) {
    char ipbuf[INET6_ADDRSTRLEN];
    ipbuf[0] = '-'; ipbuf[1] = '\0';
    if (fd >= 0 && fd <= 2147483647LL) {
        struct sockaddr_storage ss;
        socklen_t slen = (socklen_t)sizeof(ss);
        if (getpeername((int)fd, (struct sockaddr*)&ss, &slen) == 0) {
            if (ss.ss_family == AF_INET) {
                inet_ntop(AF_INET, &((struct sockaddr_in*)&ss)->sin_addr, ipbuf, sizeof(ipbuf));
            } else if (ss.ss_family == AF_INET6) {
                inet_ntop(AF_INET6, &((struct sockaddr_in6*)&ss)->sin6_addr, ipbuf, sizeof(ipbuf));
            }
        }
    }
    size_t n = strlen(ipbuf);
#ifdef TK_NATIVE_STR
    return tk_cstr_new_utf8((const uint8_t*)ipbuf, (int64_t)n);
#elif defined(TK_HAS_RT_DROP)
    return tk_rt_str_intern((const uint8_t*)ipbuf, n);
#else
    return 0;
#endif
}

static inline int64_t tk_net_socket_fd(int64_t fd) {
    return (fd >= 0 && fd <= 2147483647LL) ? fd : -1;
}

static TK_NOINLINE int64_t tk_net_tcp_port(int64_t fd) {
    if (fd < 0 || fd > 2147483647LL) return -1;
    struct sockaddr_storage ss;
    socklen_t slen = (socklen_t)sizeof(ss);
    if (getsockname((int)fd, (struct sockaddr*)&ss, &slen) != 0) return -1;
    if (ss.ss_family == AF_INET) {
        return (int64_t)ntohs(((struct sockaddr_in*)&ss)->sin_port);
    } else if (ss.ss_family == AF_INET6) {
        return (int64_t)ntohs(((struct sockaddr_in6*)&ss)->sin6_port);
    }
    return -1;
}
#endif
#endif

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
static TK_NOINLINE void tk_buf_arr_tls_cleanup(void) {
#ifdef TK_MT
    if (tk_tls_buf_tbl) {
        TkMtBufTable* tbl = tk_tls_buf_tbl;
        if (tk_tls_tid > 0U && tk_tls_tid < 4096U) {
            atomic_store_explicit(&tk_mt_buf_tables[tk_tls_tid], NULL, memory_order_release);
        }
        uint32_t used = atomic_load_explicit(&tbl->used, memory_order_relaxed);
        uint32_t nchunks = (used + 1023U) >> 10;
        if (nchunks > 1024U) nchunks = 1024U;
        for (uint32_t c = 0; c < nchunks; c++) {
            TkBuf* chunk = atomic_load_explicit(&tbl->chunks[c], memory_order_relaxed);
            if (!chunk) continue;
            uint32_t start = (c == 0U) ? 1U : 0U;
            uint32_t end = ((c + 1U) << 10) <= used ? 1024U : (used & 1023U);
            for (uint32_t j = start; j < end; j++) {
                if (chunk[j].alive && chunk[j].ptr) {
#ifndef _WIN32
                    if (chunk[j].mmap_len > 0) munmap(chunk[j].ptr, chunk[j].mmap_len);
                    else free(chunk[j].ptr);
#else
                    free(chunk[j].ptr);
#endif
                }
            }
            free(chunk);
        }
        free(tbl);
        tk_tls_buf_tbl = NULL;
    }
    if (tk_buf_free_list) { free(tk_buf_free_list); tk_buf_free_list = NULL; tk_buf_free_len = 0; tk_buf_free_cap = 0; }
    if (tk_tls_arr_tbl) {
        TkMtArrTable* tbl = tk_tls_arr_tbl;
        if (tk_tls_tid > 0U && tk_tls_tid < 4096U) {
            atomic_store_explicit(&tk_mt_arr_tables[tk_tls_tid], NULL, memory_order_release);
        }
        uint32_t used = atomic_load_explicit(&tbl->used, memory_order_relaxed);
        uint32_t nchunks = (used + 1023U) >> 10;
        if (nchunks > 1024U) nchunks = 1024U;
        for (uint32_t c = 0; c < nchunks; c++) {
            TkArr* chunk = atomic_load_explicit(&tbl->chunks[c], memory_order_relaxed);
            if (!chunk) continue;
            uint32_t start = (c == 0U) ? 1U : 0U;
            uint32_t end = ((c + 1U) << 10) <= used ? 1024U : (used & 1023U);
            for (uint32_t j = start; j < end; j++) {
                if (chunk[j].alive && chunk[j].ptr) {
#ifndef _WIN32
                    if (chunk[j].mmap_len > 0) munmap(chunk[j].ptr, chunk[j].mmap_len);
                    else free(chunk[j].ptr);
#else
                    free(chunk[j].ptr);
#endif
                }
            }
            free(chunk);
        }
        free(tbl);
        tk_tls_arr_tbl = NULL;
    }
    if (tk_arr_free_list) { free(tk_arr_free_list); tk_arr_free_list = NULL; tk_arr_free_len = 0; tk_arr_free_cap = 0; }
    tk_tls_tid = 0U;
    tk_tls_tid_prefix = 0U;
#else
    if (tk_buf_slots) {
        for (uint32_t i = 1; i < tk_buf_slot_used; i++) {
            if (tk_buf_slots[i].alive && tk_buf_slots[i].ptr) {
#ifndef _WIN32
                if (tk_buf_slots[i].mmap_len > 0) munmap(tk_buf_slots[i].ptr, tk_buf_slots[i].mmap_len);
                else free(tk_buf_slots[i].ptr);
#else
                free(tk_buf_slots[i].ptr);
#endif
            }
        }
        free(tk_buf_slots); tk_buf_slots = NULL; tk_buf_slot_cap = 0; tk_buf_slot_used = 1;
    }
    if (tk_buf_free_list) { free(tk_buf_free_list); tk_buf_free_list = NULL; tk_buf_free_len = 0; tk_buf_free_cap = 0; }
    if (tk_arr_slots) {
        for (uint32_t i = 1; i < tk_arr_slot_used; i++) {
            if (tk_arr_slots[i].alive && tk_arr_slots[i].ptr) {
#ifndef _WIN32
                if (tk_arr_slots[i].mmap_len > 0) munmap(tk_arr_slots[i].ptr, tk_arr_slots[i].mmap_len);
                else free(tk_arr_slots[i].ptr);
#else
                free(tk_arr_slots[i].ptr);
#endif
            }
        }
        free(tk_arr_slots); tk_arr_slots = NULL; tk_arr_slot_cap = 0; tk_arr_slot_used = 1;
    }
    if (tk_arr_free_list) { free(tk_arr_free_list); tk_arr_free_list = NULL; tk_arr_free_len = 0; tk_arr_free_cap = 0; }
#endif
}
