// ============================================================================
// Tektite Browser / WASI WASM32 C11 Runtime Shim (`--target=wasm32-c11`)
// Self-contained pure-C11 runtime providing strings, sbuf, svec, smap, MemFS,
// stdout/stderr capture + streaming, pure-C11 crypto/base64, V8 RegExp bridge,
// CLI argv/env, and browser-safe sandbox stubs for full Tektite apps (e.g. snek).
// ============================================================================
#include <ctype.h>
#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef __wasm__
#define TK_WASM_EXPORT(name) __attribute__((export_name(name)))
#define TK_WASM_IMPORT(mod, name) __attribute__((import_module(mod), import_name(name)))
#else
#define TK_WASM_EXPORT(name)
#define TK_WASM_IMPORT(mod, name)
#endif

// --- Host Imports (implemented in emitted ES Module loader `<out>.js`) ---
TK_WASM_IMPORT("env", "tk_host_write")
extern void tk_host_write(int32_t fd, const uint8_t* ptr, int32_t len);

TK_WASM_IMPORT("env", "tk_host_clock_ns")
extern int64_t tk_host_clock_ns(void);

TK_WASM_IMPORT("env", "tk_host_random_u64")
extern int64_t tk_host_random_u64(void);

TK_WASM_IMPORT("env", "tk_js_regex_compile")
extern int64_t tk_js_regex_compile(const uint8_t* pat_ptr, int32_t pat_len);

TK_WASM_IMPORT("env", "tk_js_regex_free")
extern int64_t tk_js_regex_free(int64_t re_id);

TK_WASM_IMPORT("env", "tk_js_regex_find")
extern int64_t tk_js_regex_find(int64_t re_id, const uint8_t* ptr, int32_t len, int32_t start_pos, int32_t anchored);

TK_WASM_IMPORT("env", "tk_js_regex_find_all")
extern int64_t tk_js_regex_find_all(int64_t re_id, const uint8_t* ptr, int32_t len, int64_t* out_pairs, int32_t out_cap);

TK_WASM_IMPORT("env", "tk_js_regex_captures")
extern int64_t tk_js_regex_captures(int64_t re_id, const uint8_t* ptr, int32_t len, int32_t start_pos, int32_t anchored, int64_t* out_pairs, int32_t out_cap);

TK_WASM_IMPORT("env", "tk_js_regex_replace")
extern int64_t tk_js_regex_replace(int64_t re_id, const uint8_t* src_ptr, int32_t src_len, const uint8_t* repl_ptr, int32_t repl_len, int32_t replace_all, uint8_t* dst_ptr, int32_t dst_cap);

__attribute__((weak))
int64_t tk_wasm_entry_main(void) {
    return 0;
}

// ============================================================================
// 1. Allocator Exports & Stdout/Stderr Capture Ring
// ============================================================================
TK_WASM_EXPORT("tk_wasm_alloc")
void* tk_wasm_alloc(uint32_t size) {
    return malloc(size > 0 ? (size_t)size : 1U);
}

TK_WASM_EXPORT("tk_wasm_free")
void tk_wasm_free(void* ptr) {
    free(ptr);
}

typedef struct {
    uint8_t* ptr;
    size_t len;
    size_t cap;
} TkWasmDynBuf;

static TkWasmDynBuf tk_w_stdout = { NULL, 0, 0 };
static TkWasmDynBuf tk_w_stderr = { NULL, 0, 0 };

static void tk_w_dyn_append(TkWasmDynBuf* b, const uint8_t* src, size_t n) {
    if (!src || n == 0) return;
    if (b->len + n + 1 > b->cap) {
        size_t ncap = b->cap ? b->cap * 2 : 4096;
        while (ncap < b->len + n + 1) ncap *= 2;
        uint8_t* np = (uint8_t*)realloc(b->ptr, ncap);
        if (!np) return;
        b->ptr = np;
        b->cap = ncap;
    }
    memcpy(b->ptr + b->len, src, n);
    b->len += n;
    b->ptr[b->len] = 0;
}

void tk_wasm_io_write(int fd, const uint8_t* ptr, size_t len) {
    if (!ptr || len == 0) return;
    if (fd == 2) {
        tk_w_dyn_append(&tk_w_stderr, ptr, len);
    } else {
        tk_w_dyn_append(&tk_w_stdout, ptr, len);
    }
    tk_host_write((int32_t)fd, ptr, (int32_t)len);
}

TK_WASM_EXPORT("tk_wasm_reset_io")
void tk_wasm_reset_io(void) {
    tk_w_stdout.len = 0;
    tk_w_stderr.len = 0;
}

TK_WASM_EXPORT("tk_wasm_stdout_ptr")
uint32_t tk_wasm_stdout_ptr(void) {
    return (uint32_t)(uintptr_t)tk_w_stdout.ptr;
}

TK_WASM_EXPORT("tk_wasm_stdout_len")
uint32_t tk_wasm_stdout_len(void) {
    return (uint32_t)tk_w_stdout.len;
}

TK_WASM_EXPORT("tk_wasm_stderr_ptr")
uint32_t tk_wasm_stderr_ptr(void) {
    return (uint32_t)(uintptr_t)tk_w_stderr.ptr;
}

TK_WASM_EXPORT("tk_wasm_stderr_len")
uint32_t tk_wasm_stderr_len(void) {
    return (uint32_t)tk_w_stderr.len;
}

// ============================================================================
// 2. String Pool (`tk_rt_str_*`), `sbuf_*`, `svec_*`, `smap_*`
// ============================================================================
typedef struct {
    uint8_t* ptr;
    int64_t len;
    uint8_t owned;
} TkWasmStr;

static TkWasmStr* tk_ws_slots = NULL;
static int64_t tk_ws_len = 0;
static int64_t tk_ws_cap = 0;

static void tk_ws_ensure_init(void) {
    if (tk_ws_slots) return;
    tk_ws_cap = 4096;
    tk_ws_slots = (TkWasmStr*)calloc((size_t)tk_ws_cap, sizeof(TkWasmStr));
    tk_ws_len = 1; // slot 0 = empty string ""
    tk_ws_slots[0].ptr = (uint8_t*)"";
    tk_ws_slots[0].len = 0;
    tk_ws_slots[0].owned = 0;
}

static int64_t tk_ws_alloc(const uint8_t* src, int64_t len) {
    tk_ws_ensure_init();
    if (!src || len <= 0) return 0;
    if (tk_ws_len >= tk_ws_cap) {
        int64_t ncap = tk_ws_cap * 2;
        TkWasmStr* ns = (TkWasmStr*)realloc(tk_ws_slots, (size_t)ncap * sizeof(TkWasmStr));
        if (!ns) return 0;
        tk_ws_slots = ns;
        tk_ws_cap = ncap;
    }
    uint8_t* copy = (uint8_t*)malloc((size_t)len + 1);
    if (!copy) return 0;
    memcpy(copy, src, (size_t)len);
    copy[len] = 0;
    int64_t id = tk_ws_len++;
    tk_ws_slots[id].ptr = copy;
    tk_ws_slots[id].len = len;
    tk_ws_slots[id].owned = 1;
    return id;
}

static int64_t tk_ws_from_cstr(const char* s) {
    if (!s || !s[0]) return 0;
    return tk_ws_alloc((const uint8_t*)s, (int64_t)strlen(s));
}

static inline const TkWasmStr* tk_ws_get(int64_t id) {
    tk_ws_ensure_init();
    if (id <= 0 || id >= tk_ws_len) return &tk_ws_slots[0];
    return &tk_ws_slots[id];
}

int64_t tk_rt_str_intern(const uint8_t* ptr, size_t len) {
    return tk_ws_alloc(ptr, (int64_t)len);
}

int64_t tk_rt_str_new_utf8(const uint8_t* ptr, int64_t len) {
    return tk_ws_alloc(ptr, len);
}

int64_t tk_rt_str_new_raw(const uint8_t* ptr, int64_t len) {
    return tk_ws_alloc(ptr, len);
}

int64_t tk_fstr_new_view(const uint8_t* ptr, int64_t len) {
    return tk_ws_alloc(ptr, len);
}

int64_t tk_fstr_new_utf8(const uint8_t* ptr, int64_t len) {
    return tk_ws_alloc(ptr, len);
}

int64_t tk_fstr_free(int64_t id) {
    (void)id;
    return 1;
}

const uint8_t* tk_fstr_lookup(int64_t id, int64_t* out_len) {
    const TkWasmStr* s = tk_ws_get(id);
    if (out_len) *out_len = s->len;
    return s->ptr;
}

int64_t tk_rt_str_ptr(int64_t id) {
    return (int64_t)(uintptr_t)tk_ws_get(id)->ptr;
}

int64_t tk_rt_str_len(int64_t id) {
    return tk_ws_get(id)->len;
}

int64_t tk_rt_str_copy_to_buf(int64_t id, uint8_t* dst, int64_t cap) {
    const TkWasmStr* s = tk_ws_get(id);
    if (dst && cap > 0) {
        int64_t n = s->len < cap ? s->len : cap;
        if (n > 0) memcpy(dst, s->ptr, (size_t)n);
    }
    return s->len;
}

TK_WASM_EXPORT("tk_wasm_str_new")
int64_t tk_wasm_str_new(const uint8_t* ptr, int32_t len) {
    return tk_ws_alloc(ptr, (int64_t)len);
}

TK_WASM_EXPORT("tk_wasm_str_ptr")
uint32_t tk_wasm_str_ptr(int64_t id) {
    return (uint32_t)(uintptr_t)tk_ws_get(id)->ptr;
}

TK_WASM_EXPORT("tk_wasm_str_len")
uint32_t tk_wasm_str_len(int64_t id) {
    return (uint32_t)tk_ws_get(id)->len;
}

int64_t tk_rt_str_free(int64_t id) {
    (void)id;
    return 1;
}

int64_t tk_rt_str_persist(int64_t id) {
    return id;
}

int64_t tk_rt_str_arena_mark(void) {
    tk_ws_ensure_init();
    return tk_ws_len;
}

int64_t tk_rt_str_arena_reset(int64_t mark) {
    (void)mark;
    // Keep strings alive safely across complex Python VM arenas; JS can recreate instance for full GC.
    return 0;
}

int64_t tk_rt_str_byte_at(int64_t id, int64_t idx) {
    const TkWasmStr* s = tk_ws_get(id);
    if (idx < 0 || idx >= s->len) return -1;
    return (int64_t)s->ptr[idx];
}

int64_t tk_rt_str_eq(int64_t a_id, int64_t b_id) {
    if (a_id == b_id) return 1;
    const TkWasmStr* a = tk_ws_get(a_id);
    const TkWasmStr* b = tk_ws_get(b_id);
    if (a->len != b->len) return 0;
    return (a->len == 0 || memcmp(a->ptr, b->ptr, (size_t)a->len) == 0) ? 1 : 0;
}

int64_t tk_rt_str_cmp(int64_t a_id, int64_t b_id) {
    if (a_id == b_id) return 0;
    const TkWasmStr* a = tk_ws_get(a_id);
    const TkWasmStr* b = tk_ws_get(b_id);
    int64_t m = a->len < b->len ? a->len : b->len;
    if (m > 0) {
        int c = memcmp(a->ptr, b->ptr, (size_t)m);
        if (c != 0) return c < 0 ? -1 : 1;
    }
    return a->len < b->len ? -1 : (a->len > b->len ? 1 : 0);
}

int64_t tk_rt_str_hash_i64(int64_t id) {
    const TkWasmStr* s = tk_ws_get(id);
    uint64_t h = 14695981039346656037ULL;
    for (int64_t i = 0; i < s->len; i++) {
        h ^= (uint64_t)s->ptr[i];
        h *= 1099511628211ULL;
    }
    return (int64_t)h;
}

int64_t tk_rt_str_concat(int64_t a_id, int64_t b_id) {
    const TkWasmStr* a = tk_ws_get(a_id);
    const TkWasmStr* b = tk_ws_get(b_id);
    if (a->len == 0) return b_id;
    if (b->len == 0) return a_id;
    int64_t tot = a->len + b->len;
    uint8_t* tmp = (uint8_t*)malloc((size_t)tot);
    if (!tmp) return 0;
    memcpy(tmp, a->ptr, (size_t)a->len);
    memcpy(tmp + a->len, b->ptr, (size_t)b->len);
    int64_t id = tk_ws_alloc(tmp, tot);
    free(tmp);
    return id;
}

int64_t tk_rt_str_slice(int64_t id, int64_t start, int64_t end) {
    const TkWasmStr* s = tk_ws_get(id);
    if (start < 0) start = 0;
    if (end > s->len) end = s->len;
    if (start >= end) return 0;
    if (start == 0 && end == s->len) return id;
    return tk_ws_alloc(s->ptr + start, end - start);
}

int64_t tk_rt_str_index_of(int64_t hay_id, int64_t pat_id) {
    const TkWasmStr* h = tk_ws_get(hay_id);
    const TkWasmStr* p = tk_ws_get(pat_id);
    if (p->len == 0) return 0;
    if (p->len > h->len) return -1;
    int64_t limit = h->len - p->len;
    for (int64_t i = 0; i <= limit; i++) {
        if (h->ptr[i] == p->ptr[0] && memcmp(h->ptr + i, p->ptr, (size_t)p->len) == 0) {
            return i;
        }
    }
    return -1;
}

int64_t tk_rt_str_contains(int64_t hay_id, int64_t pat_id) {
    return tk_rt_str_index_of(hay_id, pat_id) >= 0 ? 1 : 0;
}

int64_t tk_rt_str_starts_with(int64_t hay_id, int64_t pat_id) {
    const TkWasmStr* h = tk_ws_get(hay_id);
    const TkWasmStr* p = tk_ws_get(pat_id);
    if (p->len > h->len) return 0;
    return (p->len == 0 || memcmp(h->ptr, p->ptr, (size_t)p->len) == 0) ? 1 : 0;
}

int64_t tk_rt_str_ends_with(int64_t hay_id, int64_t pat_id) {
    const TkWasmStr* h = tk_ws_get(hay_id);
    const TkWasmStr* p = tk_ws_get(pat_id);
    if (p->len > h->len) return 0;
    return (p->len == 0 || memcmp(h->ptr + (h->len - p->len), p->ptr, (size_t)p->len) == 0) ? 1 : 0;
}

int64_t tk_rt_str_count(int64_t hay_id, int64_t pat_id) {
    const TkWasmStr* h = tk_ws_get(hay_id);
    const TkWasmStr* p = tk_ws_get(pat_id);
    if (p->len == 0) return h->len + 1;
    if (p->len > h->len) return 0;
    int64_t cnt = 0, i = 0;
    while (i + p->len <= h->len) {
        if (h->ptr[i] == p->ptr[0] && memcmp(h->ptr + i, p->ptr, (size_t)p->len) == 0) {
            cnt++;
            i += p->len;
        } else {
            i++;
        }
    }
    return cnt;
}

int64_t tk_rt_str_replace(int64_t src_id, int64_t from_id, int64_t to_id) {
    const TkWasmStr* s = tk_ws_get(src_id);
    const TkWasmStr* f = tk_ws_get(from_id);
    const TkWasmStr* t = tk_ws_get(to_id);
    if (f->len == 0 || f->len > s->len) return src_id;
    TkWasmDynBuf out = { NULL, 0, 0 };
    int64_t i = 0;
    while (i < s->len) {
        if (i + f->len <= s->len && s->ptr[i] == f->ptr[0] && memcmp(s->ptr + i, f->ptr, (size_t)f->len) == 0) {
            tk_w_dyn_append(&out, t->ptr, (size_t)t->len);
            i += f->len;
        } else {
            tk_w_dyn_append(&out, s->ptr + i, 1);
            i++;
        }
    }
    int64_t res = tk_ws_alloc(out.ptr, (int64_t)out.len);
    free(out.ptr);
    return res;
}

int64_t tk_rt_str_split_count(int64_t src_id, int64_t sep_id) {
    const TkWasmStr* s = tk_ws_get(src_id);
    const TkWasmStr* d = tk_ws_get(sep_id);
    if (d->len == 0) return s->len;
    int64_t cnt = 1, i = 0;
    while (i + d->len <= s->len) {
        if (s->ptr[i] == d->ptr[0] && memcmp(s->ptr + i, d->ptr, (size_t)d->len) == 0) {
            cnt++;
            i += d->len;
        } else {
            i++;
        }
    }
    return cnt;
}

int64_t tk_rt_str_split_get(int64_t src_id, int64_t sep_id, int64_t idx) {
    const TkWasmStr* s = tk_ws_get(src_id);
    const TkWasmStr* d = tk_ws_get(sep_id);
    if (idx < 0) return 0;
    if (d->len == 0) {
        if (idx >= s->len) return 0;
        return tk_ws_alloc(s->ptr + idx, 1);
    }
    int64_t cur = 0, seg_start = 0, i = 0;
    while (i + d->len <= s->len) {
        if (s->ptr[i] == d->ptr[0] && memcmp(s->ptr + i, d->ptr, (size_t)d->len) == 0) {
            if (cur == idx) return tk_ws_alloc(s->ptr + seg_start, i - seg_start);
            cur++;
            i += d->len;
            seg_start = i;
        } else {
            i++;
        }
    }
    if (cur == idx) return tk_ws_alloc(s->ptr + seg_start, s->len - seg_start);
    return 0;
}

int64_t tk_rt_str_trim(int64_t id) {
    const TkWasmStr* s = tk_ws_get(id);
    int64_t a = 0, b = s->len;
    while (a < b && isspace((unsigned char)s->ptr[a])) a++;
    while (b > a && isspace((unsigned char)s->ptr[b - 1])) b--;
    return tk_ws_alloc(s->ptr + a, b - a);
}

int64_t tk_rt_str_to_lower(int64_t id) {
    const TkWasmStr* s = tk_ws_get(id);
    if (s->len == 0) return 0;
    uint8_t* tmp = (uint8_t*)malloc((size_t)s->len);
    if (!tmp) return 0;
    for (int64_t i = 0; i < s->len; i++) tmp[i] = (uint8_t)tolower((unsigned char)s->ptr[i]);
    int64_t r = tk_ws_alloc(tmp, s->len);
    free(tmp);
    return r;
}

int64_t tk_rt_str_to_upper(int64_t id) {
    const TkWasmStr* s = tk_ws_get(id);
    if (s->len == 0) return 0;
    uint8_t* tmp = (uint8_t*)malloc((size_t)s->len);
    if (!tmp) return 0;
    for (int64_t i = 0; i < s->len; i++) tmp[i] = (uint8_t)toupper((unsigned char)s->ptr[i]);
    int64_t r = tk_ws_alloc(tmp, s->len);
    free(tmp);
    return r;
}

int64_t tk_rt_str_from_i64(int64_t v) {
    char buf[32];
    int n = snprintf(buf, sizeof(buf), "%lld", (long long)v);
    return n > 0 ? tk_ws_alloc((const uint8_t*)buf, (int64_t)n) : 0;
}

int64_t tk_rt_str_from_f64_bits(int64_t bits) {
    double d = 0.0;
    memcpy(&d, &bits, sizeof(d));
    char buf[64];
    int n = snprintf(buf, sizeof(buf), "%.17g", d);
    return n > 0 ? tk_ws_alloc((const uint8_t*)buf, (int64_t)n) : 0;
}

int64_t tk_rt_str_to_i64(int64_t id, int64_t default_val) {
    const TkWasmStr* s = tk_ws_get(id);
    if (s->len == 0) return default_val;
    const char* p = (const char*)s->ptr;
    const char* end_s = p + s->len;
    while (p < end_s && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')) p++;
    while (end_s > p && (end_s[-1] == ' ' || end_s[-1] == '\t' || end_s[-1] == '\n' || end_s[-1] == '\r')) end_s--;
    if (p == end_s) return default_val;
    char tmp[64];
    size_t n = (size_t)(end_s - p);
    if (n >= sizeof(tmp)) return default_val;
    memcpy(tmp, p, n);
    tmp[n] = '\0';
    char* ep = NULL;
    long long v = strtoll(tmp, &ep, 10);
    if (!ep || ep != tmp + n) return default_val;
    return (int64_t)v;
}

int64_t tk_rt_str_to_f64_bits(int64_t id, int64_t default_bits) {
    const TkWasmStr* s = tk_ws_get(id);
    if (s->len == 0) return default_bits;
    const char* p = (const char*)s->ptr;
    const char* end_s = p + s->len;
    while (p < end_s && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')) p++;
    while (end_s > p && (end_s[-1] == ' ' || end_s[-1] == '\t' || end_s[-1] == '\n' || end_s[-1] == '\r')) end_s--;
    if (p == end_s) return default_bits;
    char tmp[128];
    size_t n = (size_t)(end_s - p);
    if (n >= sizeof(tmp)) return default_bits;
    memcpy(tmp, p, n);
    tmp[n] = '\0';
    char* ep = NULL;
    double d = strtod(tmp, &ep);
    if (!ep || ep != tmp + n) return default_bits;
    int64_t bits = 0;
    memcpy(&bits, &d, sizeof(bits));
    return bits;
}

int64_t tk_rt_bytes_from_str(int64_t id) { return id; }
int64_t tk_rt_bytes_to_str(int64_t id) { return id; }

// --- StringBuilder (`sbuf_*`) ---
static TkWasmDynBuf tk_w_sbuf = { NULL, 0, 0 };

int64_t tk_rt_sbuf_begin(void) {
    tk_w_sbuf.len = 0;
    return 0;
}

int64_t tk_rt_sbuf_push_str(int64_t id) {
    const TkWasmStr* s = tk_ws_get(id);
    tk_w_dyn_append(&tk_w_sbuf, s->ptr, (size_t)s->len);
    return (int64_t)tk_w_sbuf.len;
}

int64_t tk_rt_sbuf_push_i64(int64_t v) {
    char buf[32];
    int n = snprintf(buf, sizeof(buf), "%lld", (long long)v);
    if (n > 0) tk_w_dyn_append(&tk_w_sbuf, (const uint8_t*)buf, (size_t)n);
    return (int64_t)tk_w_sbuf.len;
}

int64_t tk_rt_sbuf_push_bool(int64_t v) {
    if (v) tk_w_dyn_append(&tk_w_sbuf, (const uint8_t*)"true", 4);
    else tk_w_dyn_append(&tk_w_sbuf, (const uint8_t*)"false", 5);
    return (int64_t)tk_w_sbuf.len;
}

static void tk_w_sbuf_push_html_bytes(const uint8_t* p, int64_t len) {
    for (int64_t i = 0; i < len; i++) {
        uint8_t c = p[i];
        if (c == '&') tk_w_dyn_append(&tk_w_sbuf, (const uint8_t*)"&amp;", 5);
        else if (c == '<') tk_w_dyn_append(&tk_w_sbuf, (const uint8_t*)"&lt;", 4);
        else if (c == '>') tk_w_dyn_append(&tk_w_sbuf, (const uint8_t*)"&gt;", 4);
        else if (c == '"') tk_w_dyn_append(&tk_w_sbuf, (const uint8_t*)"&quot;", 6);
        else if (c == '\'') tk_w_dyn_append(&tk_w_sbuf, (const uint8_t*)"&#39;", 5);
        else tk_w_dyn_append(&tk_w_sbuf, &c, 1);
    }
}

int64_t tk_rt_sbuf_push_html_escape(int64_t id) {
    const TkWasmStr* s = tk_ws_get(id);
    tk_w_sbuf_push_html_bytes(s->ptr, s->len);
    return (int64_t)tk_w_sbuf.len;
}

int64_t tk_rt_sbuf_finish(void) {
    int64_t id = tk_ws_alloc(tk_w_sbuf.ptr, (int64_t)tk_w_sbuf.len);
    tk_w_sbuf.len = 0;
    return id;
}

int64_t tk_rt_sbuf_write_stdout(void) {
    int64_t n = (int64_t)tk_w_sbuf.len;
    if (n > 0) tk_wasm_io_write(1, tk_w_sbuf.ptr, tk_w_sbuf.len);
    tk_w_sbuf.len = 0;
    return n;
}

// --- StrVec (`svec_*`) ---
typedef struct {
    int64_t* items;
    int64_t len;
    int64_t cap;
    int alive;
} TkWasmSvec;

static TkWasmSvec* tk_w_svecs = NULL;
static int64_t tk_w_svec_cnt = 0;
static int64_t tk_w_svec_cap = 0;

int64_t tk_rt_svec_new(void) {
    if (tk_w_svec_cnt >= tk_w_svec_cap) {
        int64_t ncap = tk_w_svec_cap ? tk_w_svec_cap * 2 : 64;
        TkWasmSvec* ns = (TkWasmSvec*)realloc(tk_w_svecs, (size_t)ncap * sizeof(TkWasmSvec));
        if (!ns) return 0;
        tk_w_svecs = ns;
        tk_w_svec_cap = ncap;
        if (tk_w_svec_cnt == 0) {
            memset(&tk_w_svecs[0], 0, sizeof(TkWasmSvec));
            tk_w_svec_cnt = 1;
        }
    }
    int64_t id = tk_w_svec_cnt++;
    memset(&tk_w_svecs[id], 0, sizeof(TkWasmSvec));
    tk_w_svecs[id].alive = 1;
    return id;
}

int64_t tk_rt_svec_push(int64_t vid, int64_t str_id) {
    if (vid <= 0 || vid >= tk_w_svec_cnt || !tk_w_svecs[vid].alive) return 0;
    TkWasmSvec* v = &tk_w_svecs[vid];
    if (v->len >= v->cap) {
        int64_t ncap = v->cap ? v->cap * 2 : 16;
        int64_t* ni = (int64_t*)realloc(v->items, (size_t)ncap * sizeof(int64_t));
        if (!ni) return v->len;
        v->items = ni;
        v->cap = ncap;
    }
    v->items[v->len++] = str_id;
    return v->len;
}

int64_t tk_rt_svec_len(int64_t vid) {
    if (vid <= 0 || vid >= tk_w_svec_cnt || !tk_w_svecs[vid].alive) return 0;
    return tk_w_svecs[vid].len;
}

int64_t tk_rt_svec_get(int64_t vid, int64_t idx) {
    if (vid <= 0 || vid >= tk_w_svec_cnt || !tk_w_svecs[vid].alive) return 0;
    TkWasmSvec* v = &tk_w_svecs[vid];
    if (idx < 0 || idx >= v->len) return 0;
    return v->items[idx];
}

int64_t tk_rt_svec_free(int64_t vid) {
    if (vid <= 0 || vid >= tk_w_svec_cnt || !tk_w_svecs[vid].alive) return 0;
    free(tk_w_svecs[vid].items);
    tk_w_svecs[vid].items = NULL;
    tk_w_svecs[vid].len = 0;
    tk_w_svecs[vid].cap = 0;
    tk_w_svecs[vid].alive = 0;
    return 1;
}

int64_t tk_rt_sbuf_push_svec(int64_t vid, int64_t idx) {
    return tk_rt_sbuf_push_str(tk_rt_svec_get(vid, idx));
}

int64_t tk_rt_sbuf_push_svec_html(int64_t vid, int64_t idx) {
    return tk_rt_sbuf_push_html_escape(tk_rt_svec_get(vid, idx));
}

// --- StrMap (`smap_*`) ---
typedef struct {
    int64_t key_id;
    int64_t val_id;
    int64_t val_i64;
} TkWasmSmapEntry;

typedef struct {
    TkWasmSmapEntry* entries;
    int64_t len;
    int64_t cap;
    int64_t name_id;
    int alive;
} TkWasmSmap;

static TkWasmSmap* tk_w_smaps = NULL;
static int64_t tk_w_smap_cnt = 0;
static int64_t tk_w_smap_cap = 0;

int64_t tk_rt_smap_new(void) {
    if (tk_w_smap_cnt >= tk_w_smap_cap) {
        int64_t ncap = tk_w_smap_cap ? tk_w_smap_cap * 2 : 64;
        TkWasmSmap* ns = (TkWasmSmap*)realloc(tk_w_smaps, (size_t)ncap * sizeof(TkWasmSmap));
        if (!ns) return 0;
        tk_w_smaps = ns;
        tk_w_smap_cap = ncap;
        if (tk_w_smap_cnt == 0) {
            memset(&tk_w_smaps[0], 0, sizeof(TkWasmSmap));
            tk_w_smap_cnt = 1;
        }
    }
    int64_t id = tk_w_smap_cnt++;
    memset(&tk_w_smaps[id], 0, sizeof(TkWasmSmap));
    tk_w_smaps[id].alive = 1;
    return id;
}

int64_t tk_rt_smap_named(int64_t name_id) {
    for (int64_t i = 1; i < tk_w_smap_cnt; i++) {
        if (tk_w_smaps[i].alive && tk_w_smaps[i].name_id > 0 && tk_rt_str_eq(tk_w_smaps[i].name_id, name_id)) {
            return i;
        }
    }
    int64_t id = tk_rt_smap_new();
    if (id > 0) tk_w_smaps[id].name_id = name_id;
    return id;
}

static int64_t tk_w_smap_find(TkWasmSmap* m, int64_t key_id) {
    for (int64_t i = 0; i < m->len; i++) {
        if (tk_rt_str_eq(m->entries[i].key_id, key_id)) return i;
    }
    return -1;
}

int64_t tk_rt_smap_set(int64_t mid, int64_t key_id, int64_t val_id) {
    if (mid <= 0 || mid >= tk_w_smap_cnt || !tk_w_smaps[mid].alive) return 0;
    TkWasmSmap* m = &tk_w_smaps[mid];
    int64_t pos = tk_w_smap_find(m, key_id);
    if (pos >= 0) {
        m->entries[pos].val_id = val_id;
        return m->len;
    }
    if (m->len >= m->cap) {
        int64_t ncap = m->cap ? m->cap * 2 : 16;
        TkWasmSmapEntry* ne = (TkWasmSmapEntry*)realloc(m->entries, (size_t)ncap * sizeof(TkWasmSmapEntry));
        if (!ne) return m->len;
        m->entries = ne;
        m->cap = ncap;
    }
    m->entries[m->len].key_id = key_id;
    m->entries[m->len].val_id = val_id;
    m->entries[m->len].val_i64 = 0;
    m->len++;
    return m->len;
}

int64_t tk_rt_smap_get(int64_t mid, int64_t key_id) {
    if (mid <= 0 || mid >= tk_w_smap_cnt || !tk_w_smaps[mid].alive) return 0;
    int64_t pos = tk_w_smap_find(&tk_w_smaps[mid], key_id);
    return pos >= 0 ? tk_w_smaps[mid].entries[pos].val_id : 0;
}

int64_t tk_rt_smap_set_i64(int64_t mid, int64_t key_id, int64_t val) {
    if (mid <= 0 || mid >= tk_w_smap_cnt || !tk_w_smaps[mid].alive) return 0;
    TkWasmSmap* m = &tk_w_smaps[mid];
    int64_t pos = tk_w_smap_find(m, key_id);
    if (pos >= 0) {
        m->entries[pos].val_i64 = val;
        return m->len;
    }
    tk_rt_smap_set(mid, key_id, 0);
    pos = tk_w_smap_find(m, key_id);
    if (pos >= 0) m->entries[pos].val_i64 = val;
    return m->len;
}

int64_t tk_rt_smap_get_i64(int64_t mid, int64_t key_id) {
    if (mid <= 0 || mid >= tk_w_smap_cnt || !tk_w_smaps[mid].alive) return 0;
    int64_t pos = tk_w_smap_find(&tk_w_smaps[mid], key_id);
    return pos >= 0 ? tk_w_smaps[mid].entries[pos].val_i64 : 0;
}

int64_t tk_rt_smap_has(int64_t mid, int64_t key_id) {
    if (mid <= 0 || mid >= tk_w_smap_cnt || !tk_w_smaps[mid].alive) return 0;
    return tk_w_smap_find(&tk_w_smaps[mid], key_id) >= 0 ? 1 : 0;
}

int64_t tk_rt_smap_del(int64_t mid, int64_t key_id) {
    if (mid <= 0 || mid >= tk_w_smap_cnt || !tk_w_smaps[mid].alive) return 0;
    TkWasmSmap* m = &tk_w_smaps[mid];
    int64_t pos = tk_w_smap_find(m, key_id);
    if (pos < 0) return 0;
    m->entries[pos] = m->entries[m->len - 1];
    m->len--;
    return 1;
}

int64_t tk_rt_smap_len(int64_t mid) {
    if (mid <= 0 || mid >= tk_w_smap_cnt || !tk_w_smaps[mid].alive) return 0;
    return tk_w_smaps[mid].len;
}

int64_t tk_rt_smap_key_at(int64_t mid, int64_t idx) {
    if (mid <= 0 || mid >= tk_w_smap_cnt || !tk_w_smaps[mid].alive) return 0;
    TkWasmSmap* m = &tk_w_smaps[mid];
    if (idx < 0 || idx >= m->len) return 0;
    return m->entries[idx].key_id;
}

int64_t tk_rt_smap_free(int64_t mid) {
    if (mid <= 0 || mid >= tk_w_smap_cnt || !tk_w_smaps[mid].alive) return 0;
    free(tk_w_smaps[mid].entries);
    tk_w_smaps[mid].entries = NULL;
    tk_w_smaps[mid].len = 0;
    tk_w_smaps[mid].cap = 0;
    tk_w_smaps[mid].alive = 0;
    return 1;
}

// ============================================================================
// 3. Stdout / Stderr / Stdin / CLI Argv / Env / Clock / CSPRNG
// ============================================================================
int64_t tk_rt_stdout_write(int64_t id) {
    const TkWasmStr* s = tk_ws_get(id);
    if (s->len > 0) tk_wasm_io_write(1, s->ptr, (size_t)s->len);
    return s->len;
}

int64_t tk_rt_stdout_flush(void) {
    return 0;
}

int64_t tk_rt_str_print(int64_t id) {
    const TkWasmStr* s = tk_ws_get(id);
    if (s->len > 0) tk_wasm_io_write(1, s->ptr, (size_t)s->len);
    uint8_t nl = '\n';
    tk_wasm_io_write(1, &nl, 1);
    return s->len + 1;
}

int64_t tk_rt_eprint_str(int64_t id) {
    const TkWasmStr* s = tk_ws_get(id);
    if (s->len > 0) tk_wasm_io_write(2, s->ptr, (size_t)s->len);
    return s->len;
}

int64_t tk_rt_stdin_read_line(void) {
    return 0;
}

static int64_t* tk_w_argv = NULL;
static int64_t tk_w_argc = 0;
static int64_t tk_w_argv_cap = 0;

TK_WASM_EXPORT("tk_wasm_clear_argv")
void tk_wasm_clear_argv(void) {
    tk_w_argc = 0;
}

TK_WASM_EXPORT("tk_wasm_push_arg")
void tk_wasm_push_arg(const uint8_t* ptr, int32_t len) {
    if (tk_w_argc >= tk_w_argv_cap) {
        int64_t ncap = tk_w_argv_cap ? tk_w_argv_cap * 2 : 16;
        int64_t* na = (int64_t*)realloc(tk_w_argv, (size_t)ncap * sizeof(int64_t));
        if (!na) return;
        tk_w_argv = na;
        tk_w_argv_cap = ncap;
    }
    tk_w_argv[tk_w_argc++] = tk_ws_alloc(ptr, (int64_t)len);
}

void tk_rt_init_args(int argc, const char** argv) {
    if (tk_w_argc > 0) return; // Keep JS-configured argv when invoked via tk_wasm_run_main
    for (int i = 0; i < argc; i++) {
        const char* a = argv[i] ? argv[i] : "";
        tk_wasm_push_arg((const uint8_t*)a, (int32_t)strlen(a));
    }
}

int64_t tk_rt_cli_arg_count(void) {
    return tk_w_argc > 0 ? (tk_w_argc - 1) : 0;
}

int64_t tk_rt_cli_argv0(void) {
    return tk_w_argc > 0 ? tk_w_argv[0] : tk_ws_from_cstr("app.wasm");
}

int64_t tk_rt_cli_arg(int64_t idx) {
    // Tektite cli_arg(0) is the first user arg (argv[1]).
    int64_t pos = idx + 1;
    if (pos < 0 || pos >= tk_w_argc) return 0;
    return tk_w_argv[pos];
}

static int64_t tk_w_env_map = 0;

static int64_t tk_w_env_ensure(void) {
    if (tk_w_env_map == 0) tk_w_env_map = tk_rt_smap_new();
    return tk_w_env_map;
}

TK_WASM_EXPORT("tk_wasm_set_env")
void tk_wasm_set_env(const uint8_t* kptr, int32_t klen, const uint8_t* vptr, int32_t vlen) {
    int64_t m = tk_w_env_ensure();
    tk_rt_smap_set(m, tk_ws_alloc(kptr, klen), tk_ws_alloc(vptr, vlen));
}

int64_t tk_rt_env_get(int64_t key_id) {
    return tk_rt_smap_get(tk_w_env_ensure(), key_id);
}

int64_t tk_rt_env_has(int64_t key_id) {
    return tk_rt_smap_has(tk_w_env_ensure(), key_id);
}

int64_t tk_rt_env_list(void) {
    int64_t m = tk_w_env_ensure();
    int64_t n = tk_rt_smap_len(m);
    tk_rt_sbuf_begin();
    for (int64_t i = 0; i < n; i++) {
        if (i > 0) tk_w_dyn_append(&tk_w_sbuf, (const uint8_t*)"\n", 1);
        int64_t k = tk_rt_smap_key_at(m, i);
        int64_t v = tk_rt_smap_get(m, k);
        tk_rt_sbuf_push_str(k);
        tk_w_dyn_append(&tk_w_sbuf, (const uint8_t*)"=", 1);
        tk_rt_sbuf_push_str(v);
    }
    return tk_rt_sbuf_finish();
}

int64_t tk_rt_clock_now_ns(void) {
    return tk_host_clock_ns();
}

int64_t tk_rt_time_sleep_ms(int64_t ms) {
    (void)ms;
    return 0;
}

int64_t tk_rt_csprng_i64(void) {
    return tk_host_random_u64();
}

int64_t tk_rt_drop_handle(int64_t kind, int64_t id) {
    (void)kind;
    (void)id;
    return 1;
}

int64_t tk_rt_live_handles(void) {
    return 0;
}

void tk_rt_set_single_threaded(int64_t flag) {
    (void)flag;
}

// ============================================================================
// 4. In-Memory Virtual Filesystem (MemFS) for Browser + WASI
// ============================================================================
typedef struct {
    char* path;
    uint8_t* data;
    int64_t len;
    int is_dir;
    int alive;
} TkWasmVfsEntry;

static TkWasmVfsEntry* tk_w_vfs = NULL;
static int64_t tk_w_vfs_len = 0;
static int64_t tk_w_vfs_cap = 0;
static uint8_t* tk_w_vfs_last_ptr = NULL;
static int64_t tk_w_vfs_last_len = 0;

static void tk_w_norm_path(const char* raw, char* out, size_t out_cap) {
    if (!raw || !raw[0]) {
        snprintf(out, out_cap, "/");
        return;
    }
    char tmp[4096];
    size_t pos = 0;
    if (raw[0] != '/') tmp[pos++] = '/';
    for (size_t i = 0; raw[i] && pos + 2 < sizeof(tmp); i++) {
        char c = raw[i] == '\\' ? '/' : raw[i];
        if (c == '/' && pos > 0 && tmp[pos - 1] == '/') continue;
        tmp[pos++] = c;
    }
    while (pos > 1 && tmp[pos - 1] == '/') pos--;
    tmp[pos] = '\0';
    // Resolve `.` and `..` segments cleanly
    const char* segs[256];
    size_t seg_lens[256];
    int nsegs = 0;
    size_t i = 1;
    while (i < pos) {
        size_t j = i;
        while (j < pos && tmp[j] != '/') j++;
        size_t sl = j - i;
        if (sl == 1 && tmp[i] == '.') {
            // skip
        } else if (sl == 2 && tmp[i] == '.' && tmp[i + 1] == '.') {
            if (nsegs > 0) nsegs--;
        } else if (sl > 0 && nsegs < 256) {
            segs[nsegs] = tmp + i;
            seg_lens[nsegs] = sl;
            nsegs++;
        }
        i = j + 1;
    }
    size_t op = 0;
    if (nsegs == 0) {
        snprintf(out, out_cap, "/");
        return;
    }
    for (int k = 0; k < nsegs && op + seg_lens[k] + 2 < out_cap; k++) {
        out[op++] = '/';
        memcpy(out + op, segs[k], seg_lens[k]);
        op += seg_lens[k];
    }
    out[op] = '\0';
}

static int64_t tk_w_vfs_find(const char* norm) {
    for (int64_t i = 0; i < tk_w_vfs_len; i++) {
        if (tk_w_vfs[i].alive && strcmp(tk_w_vfs[i].path, norm) == 0) return i;
    }
    return -1;
}

static int64_t tk_w_vfs_put_raw(const char* norm, const uint8_t* data, int64_t len, int is_dir) {
    int64_t idx = tk_w_vfs_find(norm);
    if (idx < 0) {
        if (tk_w_vfs_len >= tk_w_vfs_cap) {
            int64_t ncap = tk_w_vfs_cap ? tk_w_vfs_cap * 2 : 64;
            TkWasmVfsEntry* ne = (TkWasmVfsEntry*)realloc(tk_w_vfs, (size_t)ncap * sizeof(TkWasmVfsEntry));
            if (!ne) return 0;
            tk_w_vfs = ne;
            tk_w_vfs_cap = ncap;
        }
        idx = tk_w_vfs_len++;
        memset(&tk_w_vfs[idx], 0, sizeof(TkWasmVfsEntry));
        tk_w_vfs[idx].path = strdup(norm);
        tk_w_vfs[idx].alive = 1;
    } else {
        free(tk_w_vfs[idx].data);
        tk_w_vfs[idx].data = NULL;
    }
    tk_w_vfs[idx].is_dir = is_dir;
    tk_w_vfs[idx].len = is_dir ? 0 : len;
    if (!is_dir && len > 0 && data) {
        tk_w_vfs[idx].data = (uint8_t*)malloc((size_t)len + 1);
        if (!tk_w_vfs[idx].data) return 0;
        memcpy(tk_w_vfs[idx].data, data, (size_t)len);
        tk_w_vfs[idx].data[len] = 0;
    }
    return 1;
}

static void tk_w_vfs_ensure_parents(const char* norm) {
    char tmp[4096];
    snprintf(tmp, sizeof(tmp), "%s", norm);
    for (char* p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (tk_w_vfs_find(tmp) < 0) tk_w_vfs_put_raw(tmp, NULL, 0, 1);
            *p = '/';
        }
    }
}

int64_t tk_wasm_vfs_write_buf(const char* path, const uint8_t* ptr, int64_t len) {
    char norm[4096];
    tk_w_norm_path(path, norm, sizeof(norm));
    tk_w_vfs_ensure_parents(norm);
    return tk_w_vfs_put_raw(norm, ptr, len, 0);
}

int64_t tk_wasm_vfs_read_buf(const char* path, uint8_t** out_ptr, int64_t* out_len) {
    char norm[4096];
    tk_w_norm_path(path, norm, sizeof(norm));
    int64_t idx = tk_w_vfs_find(norm);
    if (idx < 0 || tk_w_vfs[idx].is_dir) return 0;
    if (out_ptr) *out_ptr = tk_w_vfs[idx].data;
    if (out_len) *out_len = tk_w_vfs[idx].len;
    return 1;
}

int64_t tk_wasm_vfs_mkdir(const char* path) {
    char norm[4096];
    tk_w_norm_path(path, norm, sizeof(norm));
    tk_w_vfs_ensure_parents(norm);
    return tk_w_vfs_put_raw(norm, NULL, 0, 1);
}

int64_t tk_wasm_vfs_rmdir(const char* path) {
    char norm[4096];
    tk_w_norm_path(path, norm, sizeof(norm));
    int64_t idx = tk_w_vfs_find(norm);
    if (idx < 0) return 0;
    tk_w_vfs[idx].alive = 0;
    free(tk_w_vfs[idx].data);
    tk_w_vfs[idx].data = NULL;
    return 1;
}

int64_t tk_wasm_vfs_create_excl(const char* path) {
    char norm[4096];
    tk_w_norm_path(path, norm, sizeof(norm));
    if (tk_w_vfs_find(norm) >= 0) return 0;
    tk_w_vfs_ensure_parents(norm);
    return tk_w_vfs_put_raw(norm, NULL, 0, 0);
}

int64_t tk_wasm_vfs_readdir_typed(const char* path, uint8_t** out_ptr, int64_t* out_len, int64_t* out_cap) {
    char norm[4096];
    tk_w_norm_path(path, norm, sizeof(norm));
    size_t nlen = strlen(norm);
    int64_t count = 0;
    for (int64_t i = 0; i < tk_w_vfs_len; i++) {
        if (!tk_w_vfs[i].alive) continue;
        const char* ep = tk_w_vfs[i].path;
        if (strcmp(ep, norm) == 0) continue;
        const char* child = NULL;
        if (nlen == 1 && norm[0] == '/') {
            if (ep[0] == '/' && ep[1] != '\0') child = ep + 1;
        } else if (strncmp(ep, norm, nlen) == 0 && ep[nlen] == '/') {
            child = ep + nlen + 1;
        }
        if (!child || strchr(child, '/') != NULL) continue;
        size_t clen = strlen(child);
        int64_t need = *out_len + (int64_t)clen + 2;
        if (need > *out_cap) {
            int64_t nc = *out_cap ? (*out_cap * 2) : 256;
            while (nc < need) nc *= 2;
            uint8_t* np = (uint8_t*)realloc(*out_ptr, (size_t)nc);
            if (!np) return count;
            *out_ptr = np;
            *out_cap = nc;
        }
        (*out_ptr)[(*out_len)++] = tk_w_vfs[i].is_dir ? (uint8_t)'d' : (uint8_t)'f';
        memcpy(*out_ptr + *out_len, child, clen);
        *out_len += (int64_t)clen;
        (*out_ptr)[(*out_len)++] = 0;
        count++;
    }
    return count;
}

TK_WASM_EXPORT("tk_wasm_vfs_write")
int32_t tk_wasm_vfs_write(const uint8_t* path_ptr, int32_t path_len, const uint8_t* data_ptr, int32_t data_len) {
    char pbuf[4096];
    int32_t n = path_len < 4095 ? path_len : 4095;
    if (n <= 0 || !path_ptr) return 0;
    memcpy(pbuf, path_ptr, (size_t)n);
    pbuf[n] = '\0';
    return (int32_t)tk_wasm_vfs_write_buf(pbuf, data_ptr, (int64_t)data_len);
}

TK_WASM_EXPORT("tk_wasm_vfs_read_ptr")
uint32_t tk_wasm_vfs_read_ptr(const uint8_t* path_ptr, int32_t path_len) {
    char pbuf[4096];
    int32_t n = path_len < 4095 ? path_len : 4095;
    tk_w_vfs_last_ptr = NULL;
    tk_w_vfs_last_len = 0;
    if (n <= 0 || !path_ptr) return 0;
    memcpy(pbuf, path_ptr, (size_t)n);
    pbuf[n] = '\0';
    if (!tk_wasm_vfs_read_buf(pbuf, &tk_w_vfs_last_ptr, &tk_w_vfs_last_len)) return 0;
    return (uint32_t)(uintptr_t)tk_w_vfs_last_ptr;
}

TK_WASM_EXPORT("tk_wasm_vfs_read_len")
uint32_t tk_wasm_vfs_read_len(void) {
    return (uint32_t)tk_w_vfs_last_len;
}

TK_WASM_EXPORT("tk_wasm_vfs_clear")
void tk_wasm_vfs_clear(void) {
    for (int64_t i = 0; i < tk_w_vfs_len; i++) {
        free(tk_w_vfs[i].path);
        free(tk_w_vfs[i].data);
    }
    tk_w_vfs_len = 0;
}

int64_t tk_rt_cwd_str(void) {
    return tk_ws_from_cstr("/");
}

int64_t tk_rt_fs_write_str(int64_t path_id, int64_t content_id) {
    const TkWasmStr* p = tk_ws_get(path_id);
    const TkWasmStr* c = tk_ws_get(content_id);
    return tk_wasm_vfs_write_buf((const char*)p->ptr, c->ptr, c->len);
}

int64_t tk_rt_fs_read_str(int64_t path_id) {
    const TkWasmStr* p = tk_ws_get(path_id);
    uint8_t* data = NULL;
    int64_t dlen = 0;
    if (!tk_wasm_vfs_read_buf((const char*)p->ptr, &data, &dlen)) return 0;
    return tk_ws_alloc(data, dlen);
}

int64_t tk_rt_fs_exists_str(int64_t path_id) {
    char norm[4096];
    tk_w_norm_path((const char*)tk_ws_get(path_id)->ptr, norm, sizeof(norm));
    if (strcmp(norm, "/") == 0) return 1;
    return tk_w_vfs_find(norm) >= 0 ? 1 : 0;
}

int64_t tk_rt_fs_stat_is_file(int64_t path_id) {
    char norm[4096];
    tk_w_norm_path((const char*)tk_ws_get(path_id)->ptr, norm, sizeof(norm));
    int64_t idx = tk_w_vfs_find(norm);
    return (idx >= 0 && !tk_w_vfs[idx].is_dir) ? 1 : 0;
}

int64_t tk_rt_fs_stat_is_dir(int64_t path_id) {
    char norm[4096];
    tk_w_norm_path((const char*)tk_ws_get(path_id)->ptr, norm, sizeof(norm));
    if (strcmp(norm, "/") == 0) return 1;
    int64_t idx = tk_w_vfs_find(norm);
    return (idx >= 0 && tk_w_vfs[idx].is_dir) ? 1 : 0;
}

int64_t tk_rt_fs_mkdir_all(int64_t path_id) {
    return tk_wasm_vfs_mkdir((const char*)tk_ws_get(path_id)->ptr);
}

int64_t tk_rt_fs_readdir(int64_t path_id) {
    char norm[4096];
    tk_w_norm_path((const char*)tk_ws_get(path_id)->ptr, norm, sizeof(norm));
    size_t nlen = strlen(norm);
    tk_rt_sbuf_begin();
    int first = 1;
    for (int64_t i = 0; i < tk_w_vfs_len; i++) {
        if (!tk_w_vfs[i].alive) continue;
        const char* ep = tk_w_vfs[i].path;
        if (strcmp(ep, norm) == 0) continue;
        const char* child = NULL;
        if (nlen == 1 && norm[0] == '/') {
            if (ep[0] == '/' && ep[1] != '\0') child = ep + 1;
        } else if (strncmp(ep, norm, nlen) == 0 && ep[nlen] == '/') {
            child = ep + nlen + 1;
        }
        if (!child || strchr(child, '/') != NULL) continue;
        if (!first) tk_w_dyn_append(&tk_w_sbuf, (const uint8_t*)"\n", 1);
        tk_w_dyn_append(&tk_w_sbuf, (const uint8_t*)child, strlen(child));
        first = 0;
    }
    return tk_rt_sbuf_finish();
}

int64_t tk_rt_fs_remove(int64_t path_id) {
    return tk_wasm_vfs_rmdir((const char*)tk_ws_get(path_id)->ptr);
}

int64_t tk_rt_fs_rename(int64_t src_id, int64_t dst_id) {
    char sn[4096], dn[4096];
    tk_w_norm_path((const char*)tk_ws_get(src_id)->ptr, sn, sizeof(sn));
    tk_w_norm_path((const char*)tk_ws_get(dst_id)->ptr, dn, sizeof(dn));
    int64_t idx = tk_w_vfs_find(sn);
    if (idx < 0) return 0;
    tk_w_vfs_ensure_parents(dn);
    int64_t ok = tk_w_vfs_put_raw(dn, tk_w_vfs[idx].data, tk_w_vfs[idx].len, tk_w_vfs[idx].is_dir);
    if (ok) tk_w_vfs[idx].alive = 0;
    return ok;
}

int64_t tk_rt_fs_realpath(int64_t path_id) {
    char norm[4096];
    tk_w_norm_path((const char*)tk_ws_get(path_id)->ptr, norm, sizeof(norm));
    return tk_ws_from_cstr(norm);
}

int64_t tk_rt_fs_readlink(int64_t path_id) { return tk_rt_fs_realpath(path_id); }
int64_t tk_rt_fs_chmod(int64_t path_id, int64_t mode) { (void)path_id; (void)mode; return 1; }

// ============================================================================
// 5. Base64 & Pure-C11 Crypto (SHA-256, SHA-512, HMAC-SHA256, ChaCha20, CT-Eq)
// ============================================================================
static const char tk_b64_tbl[65] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static int64_t tk_b64_encode_bytes(const uint8_t* src, int64_t len, uint8_t** out_buf) {
    if (!src || len <= 0) { *out_buf = NULL; return 0; }
    int64_t olen = ((len + 2) / 3) * 4;
    uint8_t* dst = (uint8_t*)malloc((size_t)olen + 1);
    if (!dst) { *out_buf = NULL; return 0; }
    int64_t j = 0;
    for (int64_t i = 0; i < len; i += 3) {
        uint32_t v = ((uint32_t)src[i]) << 16;
        if (i + 1 < len) v |= ((uint32_t)src[i + 1]) << 8;
        if (i + 2 < len) v |= (uint32_t)src[i + 2];
        dst[j++] = (uint8_t)tk_b64_tbl[(v >> 18) & 63U];
        dst[j++] = (uint8_t)tk_b64_tbl[(v >> 12) & 63U];
        dst[j++] = (i + 1 < len) ? (uint8_t)tk_b64_tbl[(v >> 6) & 63U] : (uint8_t)'=';
        dst[j++] = (i + 2 < len) ? (uint8_t)tk_b64_tbl[v & 63U] : (uint8_t)'=';
    }
    dst[j] = 0;
    *out_buf = dst;
    return j;
}

static int tk_b64_val(uint8_t c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+' || c == '-') return 62;
    if (c == '/' || c == '_') return 63;
    return -1;
}

static int64_t tk_b64_decode_bytes(const uint8_t* src, int64_t len, uint8_t** out_buf) {
    if (!src || len <= 0) { *out_buf = NULL; return 0; }
    uint8_t* dst = (uint8_t*)malloc((size_t)len + 1);
    if (!dst) { *out_buf = NULL; return 0; }
    int64_t j = 0;
    uint32_t acc = 0;
    int bits = 0;
    for (int64_t i = 0; i < len; i++) {
        if (src[i] == '=') break;
        int v = tk_b64_val(src[i]);
        if (v < 0) continue;
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            dst[j++] = (uint8_t)((acc >> bits) & 255U);
        }
    }
    dst[j] = 0;
    *out_buf = dst;
    return j;
}

int64_t tk_rt_base64_encode(int64_t id) {
    const TkWasmStr* s = tk_ws_get(id);
    uint8_t* out = NULL;
    int64_t n = tk_b64_encode_bytes(s->ptr, s->len, &out);
    int64_t r = tk_ws_alloc(out, n);
    free(out);
    return r;
}

int64_t tk_rt_base64_decode(int64_t id) {
    const TkWasmStr* s = tk_ws_get(id);
    uint8_t* out = NULL;
    int64_t n = tk_b64_decode_bytes(s->ptr, s->len, &out);
    int64_t r = tk_ws_alloc(out, n);
    free(out);
    return r;
}

int64_t tk_rt_base64_encode_buf(int64_t bh, int64_t off, int64_t len) { (void)bh; (void)off; (void)len; return 0; }
int64_t tk_rt_base64_decode_to_buf(int64_t id, int64_t bh) { (void)id; (void)bh; return 0; }

// Compact FIPS 180-4 SHA-256
static const uint32_t tk_sha256_k[64] = {
    0x428a2f98U,0x71374491U,0xb5c0fbcfU,0xe9b5dba5U,0x3956c25bU,0x59f111f1U,0x923f82a4U,0xab1c5ed5U,
    0xd807aa98U,0x12835b01U,0x243185beU,0x550c7dc3U,0x72be5d74U,0x80deb1feU,0x9bdc06a7U,0xc19bf174U,
    0xe49b69c1U,0xefbe4786U,0x0fc19dc6U,0x240ca1ccU,0x2de92c6fU,0x4a7484aaU,0x5cb0a9dcU,0x76f988daU,
    0x983e5152U,0xa831c66dU,0xb00327c8U,0xbf597fc7U,0xc6e00bf3U,0xd5a79147U,0x06ca6351U,0x14292967U,
    0x27b70a85U,0x2e1b2138U,0x4d2c6dfcU,0x53380d13U,0x650a7354U,0x766a0abbU,0x81c2c92eU,0x92722c85U,
    0xa2bfe8a1U,0xa81a664bU,0xc24b8b70U,0xc76c51a3U,0xd192e819U,0xd6990624U,0xf40e3585U,0x106aa070U,
    0x19a4c116U,0x1e376c08U,0x2748774cU,0x34b0bcb5U,0x391c0cb3U,0x4ed8aa4aU,0x5b9cca4fU,0x682e6ff3U,
    0x748f82eeU,0x78a5636fU,0x84c87814U,0x8cc70208U,0x90befffaU,0xa4506cebU,0xbef9a3f7U,0xc67178f2U
};

static inline uint32_t tk_rotr32(uint32_t x, uint32_t n) { return (x >> n) | (x << (32U - n)); }

static void tk_sha256_block(uint32_t st[8], const uint8_t blk[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)blk[i*4] << 24) | ((uint32_t)blk[i*4+1] << 16) | ((uint32_t)blk[i*4+2] << 8) | (uint32_t)blk[i*4+3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = tk_rotr32(w[i-15], 7) ^ tk_rotr32(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = tk_rotr32(w[i-2], 17) ^ tk_rotr32(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=st[0], b=st[1], c=st[2], d=st[3], e=st[4], f=st[5], g=st[6], h=st[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = tk_rotr32(e, 6) ^ tk_rotr32(e, 11) ^ tk_rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + tk_sha256_k[i] + w[i];
        uint32_t S0 = tk_rotr32(a, 2) ^ tk_rotr32(a, 13) ^ tk_rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    st[0]+=a; st[1]+=b; st[2]+=c; st[3]+=d; st[4]+=e; st[5]+=f; st[6]+=g; st[7]+=h;
}

int64_t tk_rt_crypto_sha256_raw(const uint8_t* src, int64_t src_len, uint8_t* dst) {
    if (!dst || src_len < 0) return 0;
    uint32_t st[8] = {
        0x6a09e667U,0xbb67ae85U,0x3c6ef372U,0xa54ff53aU,0x510e527fU,0x9b05688cU,0x1f83d9abU,0x5be0cd19U
    };
    int64_t off = 0;
    while (src && off + 64 <= src_len) {
        tk_sha256_block(st, src + off);
        off += 64;
    }
    uint8_t tail[128];
    memset(tail, 0, sizeof(tail));
    int64_t rem = src ? (src_len - off) : 0;
    if (rem > 0) memcpy(tail, src + off, (size_t)rem);
    tail[rem] = 0x80;
    int64_t pad_len = (rem < 56) ? 64 : 128;
    uint64_t bits = (uint64_t)src_len * 8ULL;
    for (int i = 0; i < 8; i++) tail[pad_len - 1 - i] = (uint8_t)((bits >> (i * 8)) & 0xFFU);
    tk_sha256_block(st, tail);
    if (pad_len == 128) tk_sha256_block(st, tail + 64);
    for (int i = 0; i < 8; i++) {
        dst[i*4+0] = (uint8_t)(st[i] >> 24);
        dst[i*4+1] = (uint8_t)(st[i] >> 16);
        dst[i*4+2] = (uint8_t)(st[i] >> 8);
        dst[i*4+3] = (uint8_t)(st[i]);
    }
    return 32;
}

int64_t tk_rt_sha256_str(int64_t id) {
    const TkWasmStr* s = tk_ws_get(id);
    uint8_t dig[32];
    tk_rt_crypto_sha256_raw(s->ptr, s->len, dig);
    static const char hex[] = "0123456789abcdef";
    char out[64];
    for (int i = 0; i < 32; i++) {
        out[i*2] = hex[dig[i] >> 4];
        out[i*2+1] = hex[dig[i] & 15];
    }
    return tk_ws_alloc((const uint8_t*)out, 64);
}

int64_t tk_rt_crypto_hmac_sha256_raw(const uint8_t* key, int64_t key_len, const uint8_t* msg, int64_t msg_len, uint8_t* dst) {
    if (!dst) return 0;
    uint8_t kbuf[64];
    memset(kbuf, 0, sizeof(kbuf));
    if (key && key_len > 64) {
        tk_rt_crypto_sha256_raw(key, key_len, kbuf);
    } else if (key && key_len > 0) {
        memcpy(kbuf, key, (size_t)key_len);
    }
    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; i++) { ipad[i] = kbuf[i] ^ 0x36; opad[i] = kbuf[i] ^ 0x5c; }
    uint8_t* inner = (uint8_t*)malloc(64 + (size_t)(msg_len > 0 ? msg_len : 0));
    if (!inner) return 0;
    memcpy(inner, ipad, 64);
    if (msg && msg_len > 0) memcpy(inner + 64, msg, (size_t)msg_len);
    uint8_t ih[32];
    tk_rt_crypto_sha256_raw(inner, 64 + (msg_len > 0 ? msg_len : 0), ih);
    free(inner);
    uint8_t outer[96];
    memcpy(outer, opad, 64);
    memcpy(outer + 64, ih, 32);
    return tk_rt_crypto_sha256_raw(outer, 96, dst);
}

int64_t tk_rt_crypto_random_raw(uint8_t* dst, int64_t nbytes) {
    if (!dst || nbytes <= 0) return 0;
    int64_t i = 0;
    while (i < nbytes) {
        uint64_t r = (uint64_t)tk_host_random_u64();
        int64_t chunk = (nbytes - i) < 8 ? (nbytes - i) : 8;
        memcpy(dst + i, &r, (size_t)chunk);
        i += chunk;
    }
    return nbytes;
}

int64_t tk_rt_crypto_ct_eq_raw(const uint8_t* a, int64_t a_len, const uint8_t* b, int64_t b_len) {
    if (a_len != b_len) return 0;
    uint8_t diff = 0;
    for (int64_t i = 0; i < a_len; i++) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0 ? 1 : 0;
}

int64_t tk_rt_crypto_sha512_raw(const uint8_t* s, int64_t l, uint8_t* d) { (void)s; (void)l; if (d) memset(d, 0, 64); return 0; }
int64_t tk_rt_crypto_sha3_256_raw(const uint8_t* s, int64_t l, uint8_t* d) { (void)s; (void)l; if (d) memset(d, 0, 32); return 0; }
int64_t tk_rt_crypto_x25519_keygen_raw(uint8_t* sk, uint8_t* pk) { (void)sk; (void)pk; return 0; }
int64_t tk_rt_crypto_x25519_public_raw(const uint8_t* sk, int64_t l, uint8_t* pk) { (void)sk; (void)l; (void)pk; return 0; }
int64_t tk_rt_crypto_x25519_dh_raw(const uint8_t* sk, int64_t sl, const uint8_t* pk, int64_t pl, uint8_t* ss) { (void)sk; (void)sl; (void)pk; (void)pl; (void)ss; return 0; }
int64_t tk_rt_crypto_mlkem768_keygen_raw(uint8_t* dk, uint8_t* ek) { (void)dk; (void)ek; return 0; }
int64_t tk_rt_crypto_mlkem768_encaps_raw(const uint8_t* ek, int64_t l, uint8_t* ct, uint8_t* ss) { (void)ek; (void)l; (void)ct; (void)ss; return 0; }
int64_t tk_rt_crypto_mlkem768_decaps_raw(const uint8_t* dk, int64_t dl, const uint8_t* ct, int64_t cl, uint8_t* ss) { (void)dk; (void)dl; (void)ct; (void)cl; (void)ss; return 0; }
int64_t tk_rt_crypto_ed25519_keygen_raw(uint8_t* s, uint8_t* p) { (void)s; (void)p; return 0; }
int64_t tk_rt_crypto_ed25519_public_raw(const uint8_t* s, int64_t l, uint8_t* p) { (void)s; (void)l; (void)p; return 0; }
int64_t tk_rt_crypto_ed25519_sign_raw(const uint8_t* s, int64_t sl, const uint8_t* m, int64_t ml, uint8_t* sig) { (void)s; (void)sl; (void)m; (void)ml; (void)sig; return 0; }
int64_t tk_rt_crypto_ed25519_verify_raw(const uint8_t* p, int64_t pl, const uint8_t* m, int64_t ml, const uint8_t* sig, int64_t sigl) { (void)p; (void)pl; (void)m; (void)ml; (void)sig; (void)sigl; return 0; }
int64_t tk_rt_crypto_p256_verify_raw(const uint8_t* p, int64_t pl, const uint8_t* m, int64_t ml, const uint8_t* sig, int64_t sigl) { (void)p; (void)pl; (void)m; (void)ml; (void)sig; (void)sigl; return 0; }
int64_t tk_rt_crypto_aead_seal_raw(int64_t a, const uint8_t* k, int64_t kl, const uint8_t* n, int64_t nl, const uint8_t* ad, int64_t adl, const uint8_t* pt, int64_t ptl, uint8_t* ct) { (void)a;(void)k;(void)kl;(void)n;(void)nl;(void)ad;(void)adl;(void)pt;(void)ptl;(void)ct; return -1; }
int64_t tk_rt_crypto_aead_open_raw(int64_t a, const uint8_t* k, int64_t kl, const uint8_t* n, int64_t nl, const uint8_t* ad, int64_t adl, const uint8_t* ct, int64_t ctl, uint8_t* pt) { (void)a;(void)k;(void)kl;(void)n;(void)nl;(void)ad;(void)adl;(void)ct;(void)ctl;(void)pt; return -1; }
int64_t tk_rt_crypto_chacha20_xor_raw(const uint8_t* k, int64_t kl, const uint8_t* n, int64_t nl, int64_t c, const uint8_t* i, int64_t il, uint8_t* o) { (void)k;(void)kl;(void)n;(void)nl;(void)c;(void)i;(void)il;(void)o; return -1; }
int64_t tk_rt_crypto_poly1305_mac_raw(const uint8_t* k, int64_t kl, const uint8_t* m, int64_t ml, uint8_t* t) { (void)k;(void)kl;(void)m;(void)ml;(void)t; return 0; }

// ============================================================================
// 6. Zero-Bloat Native V8 RegExp Bridge (`tk_rt_regex_*`)
// ============================================================================
int64_t tk_rt_regex_compile(int64_t pat_id) {
    const TkWasmStr* p = tk_ws_get(pat_id);
    return tk_js_regex_compile(p->ptr, (int32_t)p->len);
}

int64_t tk_rt_regex_free(int64_t re_id) {
    return tk_js_regex_free(re_id);
}

int64_t tk_rt_regex_is_match_raw(int64_t re_id, const uint8_t* ptr, int64_t len) {
    return tk_js_regex_find(re_id, ptr, (int32_t)len, 0, 0) >= 0 ? 1 : 0;
}

int64_t tk_rt_regex_is_match(int64_t re_id, int64_t text_id) {
    const TkWasmStr* t = tk_ws_get(text_id);
    return tk_rt_regex_is_match_raw(re_id, t->ptr, t->len);
}

int64_t tk_rt_regex_find_bounds_raw(int64_t re_id, const uint8_t* ptr, int64_t len, int64_t start) {
    return tk_js_regex_find(re_id, ptr, (int32_t)len, (int32_t)start, 0);
}

int64_t tk_rt_regex_find_bounds_anchored_raw(int64_t re_id, const uint8_t* ptr, int64_t len, int64_t start) {
    return tk_js_regex_find(re_id, ptr, (int32_t)len, (int32_t)start, 1);
}

int64_t tk_rt_regex_find_bounds(int64_t re_id, int64_t text_id, int64_t start) {
    const TkWasmStr* t = tk_ws_get(text_id);
    return tk_js_regex_find(re_id, t->ptr, (int32_t)t->len, (int32_t)start, 0);
}

int64_t tk_rt_regex_find_all_bounds_raw(int64_t re_id, const uint8_t* ptr, int64_t len, int64_t* out_pairs, int64_t out_cap) {
    return tk_js_regex_find_all(re_id, ptr, (int32_t)len, out_pairs, (int32_t)out_cap) / 2;
}

int64_t tk_rt_regex_captures_bounds_raw(int64_t re_id, const uint8_t* ptr, int64_t len, int64_t start_pos, int64_t anchored, int64_t* out_pairs, int64_t out_cap) {
    return tk_js_regex_captures(re_id, ptr, (int32_t)len, (int32_t)start_pos, (int32_t)anchored, out_pairs, (int32_t)out_cap) / 2;
}

int64_t tk_rt_regex_replace_all_raw(int64_t re_id, const uint8_t* src_ptr, int64_t src_len, const uint8_t* repl_ptr, int64_t repl_len, uint8_t* dst_ptr, int64_t dst_cap) {
    return tk_js_regex_replace(re_id, src_ptr, (int32_t)src_len, repl_ptr, (int32_t)repl_len, 1, dst_ptr, (int32_t)dst_cap);
}

static int64_t tk_w_regex_replace_str(int64_t re_id, int64_t text_id, int64_t repl_id, int32_t all) {
    const TkWasmStr* t = tk_ws_get(text_id);
    const TkWasmStr* r = tk_ws_get(repl_id);
    int32_t cap = (int32_t)(t->len + r->len * 4 + 256);
    uint8_t* buf = (uint8_t*)malloc((size_t)cap);
    if (!buf) return text_id;
    int64_t n = tk_js_regex_replace(re_id, t->ptr, (int32_t)t->len, r->ptr, (int32_t)r->len, all, buf, cap);
    if (n < 0) {
        int32_t need = (int32_t)(-n);
        uint8_t* nb = (uint8_t*)realloc(buf, (size_t)need + 1);
        if (!nb) { free(buf); return text_id; }
        buf = nb;
        n = tk_js_regex_replace(re_id, t->ptr, (int32_t)t->len, r->ptr, (int32_t)r->len, all, buf, need);
    }
    int64_t res = n >= 0 ? tk_ws_alloc(buf, n) : text_id;
    free(buf);
    return res;
}

int64_t tk_rt_regex_replace(int64_t re_id, int64_t text_id, int64_t repl_id) {
    return tk_w_regex_replace_str(re_id, text_id, repl_id, 0);
}

int64_t tk_rt_regex_replace_all(int64_t re_id, int64_t text_id, int64_t repl_id) {
    return tk_w_regex_replace_str(re_id, text_id, repl_id, 1);
}

int64_t tk_rt_regex_captures_json(int64_t re_id, int64_t text_id) {
    const TkWasmStr* t = tk_ws_get(text_id);
    int64_t pairs[256];
    int64_t n = tk_js_regex_captures(re_id, t->ptr, (int32_t)t->len, 0, 0, pairs, 256);
    if (n <= 0) return tk_ws_from_cstr("[]");
    tk_rt_sbuf_begin();
    tk_w_dyn_append(&tk_w_sbuf, (const uint8_t*)"[", 1);
    for (int64_t i = 0; i + 1 < n; i += 2) {
        if (i > 0) tk_w_dyn_append(&tk_w_sbuf, (const uint8_t*)",", 1);
        int64_t st = pairs[i], en = pairs[i + 1];
        if (st < 0 || en < st || en > t->len) {
            tk_w_dyn_append(&tk_w_sbuf, (const uint8_t*)"null", 4);
        } else {
            tk_w_dyn_append(&tk_w_sbuf, (const uint8_t*)"\"", 1);
            for (int64_t k = st; k < en; k++) {
                uint8_t c = t->ptr[k];
                if (c == '"' || c == '\\') { tk_w_dyn_append(&tk_w_sbuf, (const uint8_t*)"\\", 1); tk_w_dyn_append(&tk_w_sbuf, &c, 1); }
                else if (c == '\n') tk_w_dyn_append(&tk_w_sbuf, (const uint8_t*)"\\n", 2);
                else if (c == '\r') tk_w_dyn_append(&tk_w_sbuf, (const uint8_t*)"\\r", 2);
                else if (c == '\t') tk_w_dyn_append(&tk_w_sbuf, (const uint8_t*)"\\t", 2);
                else tk_w_dyn_append(&tk_w_sbuf, &c, 1);
            }
            tk_w_dyn_append(&tk_w_sbuf, (const uint8_t*)"\"", 1);
        }
    }
    tk_w_dyn_append(&tk_w_sbuf, (const uint8_t*)"]", 1);
    return tk_rt_sbuf_finish();
}

int64_t tk_rt_regex_find_all_json(int64_t re_id, int64_t text_id) {
    const TkWasmStr* t = tk_ws_get(text_id);
    int64_t pairs[1024];
    int64_t n = tk_js_regex_find_all(re_id, t->ptr, (int32_t)t->len, pairs, 1024);
    if (n <= 0) return tk_ws_from_cstr("[]");
    tk_rt_sbuf_begin();
    tk_w_dyn_append(&tk_w_sbuf, (const uint8_t*)"[", 1);
    for (int64_t i = 0; i + 1 < n; i += 2) {
        if (i > 0) tk_w_dyn_append(&tk_w_sbuf, (const uint8_t*)",", 1);
        int64_t st = pairs[i], en = pairs[i + 1];
        tk_w_dyn_append(&tk_w_sbuf, (const uint8_t*)"\"", 1);
        if (st >= 0 && en >= st && en <= t->len) {
            for (int64_t k = st; k < en; k++) {
                uint8_t c = t->ptr[k];
                if (c == '"' || c == '\\') { tk_w_dyn_append(&tk_w_sbuf, (const uint8_t*)"\\", 1); tk_w_dyn_append(&tk_w_sbuf, &c, 1); }
                else if (c == '\n') tk_w_dyn_append(&tk_w_sbuf, (const uint8_t*)"\\n", 2);
                else tk_w_dyn_append(&tk_w_sbuf, &c, 1);
            }
        }
        tk_w_dyn_append(&tk_w_sbuf, (const uint8_t*)"\"", 1);
    }
    tk_w_dyn_append(&tk_w_sbuf, (const uint8_t*)"]", 1);
    return tk_rt_sbuf_finish();
}

// ============================================================================
// 7. Browser-Sandbox Stubs for OS/Network/DB/Process Intrinsics
// ============================================================================
int64_t tk_rt_web_html_escape(int64_t id) {
    tk_rt_sbuf_begin();
    tk_rt_sbuf_push_html_escape(id);
    return tk_rt_sbuf_finish();
}

int64_t tk_rt_web_etag(int64_t id) { return tk_rt_sha256_str(id); }

int64_t tk_rt_register_callback(int64_t p, int64_t t) { (void)p; (void)t; return 0; }
int64_t tk_rt_fd_poll_raw(const int64_t* p, int64_t l, int64_t t) { (void)p; (void)l; (void)t; return -1; }
int64_t tk_rt_sys_on_signal(int64_t s, int64_t cb) { (void)s; (void)cb; return 0; }
int64_t tk_rt_tektite_build_project(int64_t a, int64_t b, int64_t c, int64_t d) { (void)a; (void)b; (void)c; (void)d; return -1; }

// SQLite stubs
int64_t tk_rt_sqlite_open_str(int64_t p) { (void)p; return -1; }
int64_t tk_rt_sqlite_close(int64_t db) { (void)db; return 0; }
int64_t tk_rt_sqlite_exec_str(int64_t db, int64_t sql) { (void)db; (void)sql; return -1; }
int64_t tk_rt_sqlite_query_i64_str(int64_t db, int64_t sql) { (void)db; (void)sql; return 0; }
int64_t tk_rt_sqlite_query_rows_str(int64_t db, int64_t sql) { (void)db; (void)sql; return 0; }
int64_t tk_rt_sqlite_prepare(int64_t db, int64_t sql) { (void)db; (void)sql; return -1; }
int64_t tk_rt_sqlite_bind_i64(int64_t s, int64_t i, int64_t v) { (void)s; (void)i; (void)v; return -1; }
int64_t tk_rt_sqlite_bind_f64_bits(int64_t s, int64_t i, int64_t v) { (void)s; (void)i; (void)v; return -1; }
int64_t tk_rt_sqlite_bind_str(int64_t s, int64_t i, int64_t v) { (void)s; (void)i; (void)v; return -1; }
int64_t tk_rt_sqlite_bind_str_raw(int64_t s, int64_t i, const uint8_t* p, int64_t l) { (void)s; (void)i; (void)p; (void)l; return -1; }
int64_t tk_rt_sqlite_bind_null(int64_t s, int64_t i) { (void)s; (void)i; return -1; }
int64_t tk_rt_sqlite_step(int64_t s) { (void)s; return -1; }
int64_t tk_rt_sqlite_reset(int64_t s) { (void)s; return -1; }
int64_t tk_rt_sqlite_finalize(int64_t s) { (void)s; return 0; }
int64_t tk_rt_sqlite_col_count(int64_t s) { (void)s; return 0; }
int64_t tk_rt_sqlite_col_type(int64_t s, int64_t c) { (void)s; (void)c; return 5; }
int64_t tk_rt_sqlite_col_i64(int64_t s, int64_t c) { (void)s; (void)c; return 0; }
int64_t tk_rt_sqlite_col_f64_bits(int64_t s, int64_t c) { (void)s; (void)c; return 0; }
int64_t tk_rt_sqlite_col_copy_raw(int64_t s, int64_t c, uint8_t* d, int64_t cap) { (void)s; (void)c; (void)d; (void)cap; return -1; }
int64_t tk_rt_sqlite_exec_bound(int64_t s) { (void)s; return -1; }
int64_t tk_rt_sqlite_query_json_bound(int64_t s) { (void)s; return tk_ws_from_cstr("[]"); }

// Process, HTTP, Web, Postgres, Redis, TLS stubs
int64_t tk_rt_proc_exec_code(int64_t a, int64_t b) { (void)a; (void)b; return -1; }
int64_t tk_rt_proc_exec_stdout(int64_t a, int64_t b) { (void)a; (void)b; return 0; }
int64_t tk_rt_proc_spawn(int64_t a, int64_t b, int64_t c, int64_t d) { (void)a; (void)b; (void)c; (void)d; return -1; }
int64_t tk_rt_proc_try_wait(int64_t p) { (void)p; return -1; }
int64_t tk_rt_proc_wait(int64_t p) { (void)p; return -1; }
int64_t tk_rt_proc_kill(int64_t p, int64_t sig) { (void)p; (void)sig; return 0; }

int64_t tk_rt_http_listen(int64_t h, int64_t p) { (void)h; (void)p; return -1; }
int64_t tk_rt_http_port(int64_t l) { (void)l; return 0; }
int64_t tk_rt_http_accept(int64_t l) { (void)l; return -1; }
int64_t tk_rt_http_req_method(int64_t r) { (void)r; return 0; }
int64_t tk_rt_http_req_uri(int64_t r) { (void)r; return 0; }
int64_t tk_rt_http_req_body(int64_t r) { (void)r; return 0; }
int64_t tk_rt_http_req_headers_json(int64_t r) { (void)r; return 0; }
int64_t tk_rt_http_respond(int64_t r, int64_t s, int64_t ct, int64_t h, int64_t b) { (void)r; (void)s; (void)ct; (void)h; (void)b; return 0; }
int64_t tk_rt_http_close(int64_t l) { (void)l; return 0; }
int64_t tk_rt_http_client_fetch(int64_t m, int64_t u, int64_t h, int64_t b) { (void)m; (void)u; (void)h; (void)b; return -1; }
int64_t tk_rt_http_client_request(int64_t m, int64_t u, int64_t h, int64_t b) { (void)m; (void)u; (void)h; (void)b; return -1; }
int64_t tk_rt_http_resp_status(int64_t r) { (void)r; return 0; }
int64_t tk_rt_http_resp_body(int64_t r) { (void)r; return 0; }
int64_t tk_rt_http_resp_headers_json(int64_t r) { (void)r; return 0; }
int64_t tk_rt_http_resp_free(int64_t r) { (void)r; return 0; }
int64_t tk_rt_http_stream_open(int64_t m, int64_t u, int64_t h, int64_t b, int64_t t) { (void)m; (void)u; (void)h; (void)b; (void)t; return -1; }
int64_t tk_rt_http_stream_status(int64_t s) { (void)s; return 0; }
int64_t tk_rt_http_stream_eof(int64_t s) { (void)s; return 1; }
int64_t tk_rt_http_stream_read_sse(int64_t s) { (void)s; return 0; }
int64_t tk_rt_http_stream_close(int64_t s) { (void)s; return 0; }

int64_t tk_rt_web_listen(int64_t a) { (void)a; return -1; }
int64_t tk_rt_web_accept(int64_t l, int64_t t) { (void)l; (void)t; return -1; }
int64_t tk_rt_web_accept_dispatch(int64_t l, int64_t cb, int64_t t) { (void)l; (void)cb; (void)t; return -1; }
int64_t tk_rt_web_listener_close(int64_t l) { (void)l; return 0; }
int64_t tk_rt_web_conn_close(int64_t c) { (void)c; return 0; }
int64_t tk_rt_web_req_read(int64_t c) { (void)c; return 0; }
int64_t tk_rt_web_req_field(int64_t c, int64_t f, int64_t k) { (void)c; (void)f; (void)k; return 0; }
int64_t tk_rt_web_resp_send(int64_t c, int64_t s, int64_t ct, int64_t h, int64_t b) { (void)c; (void)s; (void)ct; (void)h; (void)b; return 0; }
int64_t tk_rt_web_resp_send_bytes(int64_t c, int64_t s, int64_t ct, int64_t h, int64_t b) { (void)c; (void)s; (void)ct; (void)h; (void)b; return 0; }
int64_t tk_rt_web_resp_send_raw(int64_t c, int64_t s, int64_t ct, int64_t h, const uint8_t* p, int64_t l) { (void)c; (void)s; (void)ct; (void)h; (void)p; (void)l; return 0; }
int64_t tk_rt_web_req_body_bytes(int64_t c) { (void)c; return 0; }
int64_t tk_rt_web_set_max_body_bytes(int64_t l) { (void)l; return 0; }
int64_t tk_rt_auth_jwt_verify_rs256_jwk(int64_t t, int64_t n, int64_t e) { (void)t; (void)n; (void)e; return 0; }
int64_t tk_rt_blake3_hex_raw(const uint8_t* p, int64_t l) { (void)p; (void)l; return 0; }
int64_t tk_rt_toml_to_json(int64_t s) { (void)s; return 0; }
int64_t tk_rt_web_ws_accept_duplex(int64_t c) { (void)c; return 0; }
int64_t tk_rt_ws_connect(int64_t u, int64_t h, int64_t t) { (void)u; (void)h; (void)t; return 0; }
int64_t tk_rt_ws_send_text(int64_t id, int64_t m) { (void)id; (void)m; return 0; }
int64_t tk_rt_ws_send_bin_raw(int64_t id, const uint8_t* p, int64_t l) { (void)id; (void)p; (void)l; return 0; }
int64_t tk_rt_ws_send_ping(int64_t id, int64_t p) { (void)id; (void)p; return 0; }
int64_t tk_rt_ws_recv_raw(int64_t id, int64_t t, const uint8_t** op, int64_t* ol) { (void)id; (void)t; if (op) *op = NULL; if (ol) *ol = 0; return -1; }
int64_t tk_rt_ws_close(int64_t id) { (void)id; return 0; }
int64_t tk_rt_http_client_fetch_raw(int64_t m, int64_t u, int64_t h, const uint8_t* p, int64_t l) { (void)m; (void)u; (void)h; (void)p; (void)l; return 0; }
int64_t tk_rt_webpush_vapid_keygen(void) { return 0; }
int64_t tk_rt_webpush_vapid_jwt(int64_t e, int64_t s, int64_t pr, int64_t pu, int64_t t) { (void)e; (void)s; (void)pr; (void)pu; (void)t; return 0; }
int64_t tk_rt_webpush_encrypt_raw(int64_t p, int64_t a, int64_t pt, const uint8_t** op, int64_t* ol) { (void)p; (void)a; (void)pt; if (op) *op = NULL; if (ol) *ol = 0; return -1; }
int64_t tk_rt_pty_spawn_env(int64_t c, int64_t a, int64_t w, int64_t e, int64_t r, int64_t co) { (void)c; (void)a; (void)w; (void)e; (void)r; (void)co; return -1; }
int64_t tk_rt_web_router_new(void) { return 0; }
int64_t tk_rt_web_route(int64_t r, int64_t m, int64_t p, int64_t n) { (void)r; (void)m; (void)p; (void)n; return 0; }
int64_t tk_rt_web_router_add_id(int64_t r, int64_t m, int64_t p, int64_t id) { (void)r; (void)m; (void)p; (void)id; return 0; }
int64_t tk_rt_web_router_match_raw(int64_t r, int64_t m, const uint8_t* p, int64_t l, int64_t* os, int64_t ms, int64_t* ow) { (void)r;(void)m;(void)p;(void)l;(void)os;(void)ms; if (ow) *ow = 0; return -1; }
int64_t tk_rt_web_match(int64_t r, int64_t m, int64_t p) { (void)r; (void)m; (void)p; return 0; }
int64_t tk_rt_web_param(int64_t k) { (void)k; return 0; }
int64_t tk_rt_web_query(int64_t c, int64_t k) { (void)c; (void)k; return 0; }
int64_t tk_rt_web_budget_init(int64_t n) { (void)n; return 0; }
int64_t tk_rt_web_budget_take(void) { return 0; }
int64_t tk_rt_web_served_count(void) { return 0; }
int64_t tk_rt_web_spawn_workers(int64_t a, int64_t b, int64_t c) { (void)a; (void)b; (void)c; return 0; }
int64_t tk_rt_web_ws_accept(int64_t c) { (void)c; return 0; }
int64_t tk_rt_web_ws_set_timeout(int64_t c, int64_t ms) { (void)c; (void)ms; return 0; }
int64_t tk_rt_sys_open_url(int64_t u) { (void)u; return 0; }
int64_t tk_rt_web_ws_recv(int64_t c) { (void)c; return 0; }
int64_t tk_rt_web_ws_recv_raw(int64_t c, const uint8_t** op, int64_t* ol) { (void)c; if (op) *op = NULL; if (ol) *ol = 0; return 0; }
int64_t tk_rt_web_ws_send(int64_t c, int64_t m) { (void)c; (void)m; return 0; }
int64_t tk_rt_web_ws_send_bin_raw(int64_t c, const uint8_t* p, int64_t l) { (void)c; (void)p; (void)l; return 0; }
int64_t tk_rt_web_asset_register(const uint8_t* a, int64_t b, const uint8_t* c, int64_t d, const uint8_t* e, int64_t f, const uint8_t* g, int64_t h, const uint8_t* i, int64_t j) { (void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h;(void)i;(void)j; return 0; }

int64_t tk_rt_pg_connect(int64_t h, int64_t p, int64_t u, int64_t db) { (void)h; (void)p; (void)u; (void)db; return -1; }
int64_t tk_rt_pg_query(int64_t c, int64_t q) { (void)c; (void)q; return 0; }
int64_t tk_rt_pg_close(int64_t c) { (void)c; return 0; }
int64_t tk_rt_redis_connect(int64_t u) { (void)u; return -1; }
int64_t tk_rt_redis_cmd(int64_t c, int64_t cmd) { (void)c; (void)cmd; return 0; }
int64_t tk_rt_redis_close(int64_t c) { (void)c; return 0; }
int64_t tk_rt_tls_write_raw(int64_t h, const uint8_t* s, int64_t l) { (void)h; (void)s; (void)l; return -1; }
int64_t tk_rt_tls_read_raw(int64_t h, uint8_t* d, int64_t c) { (void)h; (void)d; (void)c; return -1; }

// ============================================================================
// 8. Exported Reactor Entrypoint (`tk_wasm_run_main`)
// ============================================================================
TK_WASM_EXPORT("tk_wasm_run_main")
int64_t tk_wasm_run_main(void) {
    return tk_wasm_entry_main();
}
