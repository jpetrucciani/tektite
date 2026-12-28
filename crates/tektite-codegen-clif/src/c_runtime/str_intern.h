
#ifndef TK_TLS
#define TK_TLS
#endif

typedef struct {
    const uint8_t* ro_ptr; // non-NULL for .rodata literals; NULL => tk_cstr_bytes + byte_off
    int64_t len;
    size_t byte_off;
} TkCStr;

TK_GLOBAL(TK_TLS TkCStr* tk_cstr_slots, NULL);
TK_GLOBAL(TK_TLS size_t tk_cstr_cap, 0);
TK_GLOBAL(TK_TLS size_t tk_cstr_used, 1); // 0 reserved as invalid/empty
TK_GLOBAL(TK_TLS uint8_t* tk_cstr_bytes, NULL);
TK_GLOBAL(TK_TLS size_t tk_cstr_bcap, 0);
TK_GLOBAL(TK_TLS size_t tk_cstr_bused, 0);
TK_GLOBAL(TK_TLS uint8_t* tk_csbuf_data, NULL);
TK_GLOBAL(TK_TLS size_t tk_csbuf_cap, 0);
TK_GLOBAL(TK_TLS size_t tk_csbuf_len, 0);

#define TK_CSTR_MAX_SLOTS (1ULL << 26)
#define TK_CSTR_MAX_BYTES (1ULL << 34)

static TK_COLD void tk_cstr_grow_slots(void) {
    size_t ncap = tk_cstr_cap ? (tk_cstr_cap * 2) : 256;
    if (ncap <= tk_cstr_cap || ncap > TK_CSTR_MAX_SLOTS) {
        fprintf(stderr, "tektite: string slot table exhausted\n");
        exit(1);
    }
    TkCStr* ns = (TkCStr*)realloc(tk_cstr_slots, ncap * sizeof(TkCStr));
    if (!ns) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    tk_cstr_slots = ns;
    tk_cstr_cap = ncap;
}

static TK_COLD void tk_cstr_grow_bytes(size_t need) {
    if (need > TK_CSTR_MAX_BYTES) {
        fprintf(stderr, "tektite: string arena byte limit exceeded\n");
        exit(1);
    }
    size_t ncap = tk_cstr_bcap ? tk_cstr_bcap : 65536;
    while (ncap < need) {
        if (ncap >= TK_CSTR_MAX_BYTES / 2) { ncap = need; break; }
        ncap *= 2;
    }
    uint8_t* nb = (uint8_t*)realloc(tk_cstr_bytes, ncap);
    if (!nb) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    tk_cstr_bytes = nb;
    tk_cstr_bcap = ncap;
}

static TK_COLD void tk_csbuf_grow(size_t need) {
    if (need > TK_CSTR_MAX_BYTES) {
        fprintf(stderr, "tektite: string buffer limit exceeded\n");
        exit(1);
    }
    size_t ncap = tk_csbuf_cap ? tk_csbuf_cap : 256;
    while (ncap < need) {
        if (ncap >= TK_CSTR_MAX_BYTES / 2) { ncap = need; break; }
        ncap *= 2;
    }
    uint8_t* nb = (uint8_t*)realloc(tk_csbuf_data, ncap);
    if (!nb) { fprintf(stderr, "tektite: out of memory\n"); exit(1); }
    tk_csbuf_data = nb;
    tk_csbuf_cap = ncap;
}

TK_INLINE const uint8_t* tk_cstr_ptr(int64_t id, int64_t* out_len) {
    if (__builtin_expect(id <= 0 || (size_t)id >= tk_cstr_used, 0)) {
        *out_len = 0;
        return (const uint8_t*)"";
    }
    const TkCStr* s = &tk_cstr_slots[id];
    *out_len = s->len;
    return s->ro_ptr ? s->ro_ptr : (tk_cstr_bytes + s->byte_off);
}

static int64_t tk_cstr_intern_ro(const uint8_t* ro_ptr, size_t len) {
    if (__builtin_expect(tk_cstr_used >= tk_cstr_cap, 0)) tk_cstr_grow_slots();
    size_t id = tk_cstr_used++;
    tk_cstr_slots[id].ro_ptr = ro_ptr;
    tk_cstr_slots[id].len = (int64_t)len;
    tk_cstr_slots[id].byte_off = tk_cstr_bused;
    return (int64_t)id;
}

TK_INLINE int64_t tk_cstr_new_utf8(const uint8_t* ptr, int64_t len) {
    if (__builtin_expect(tk_cstr_used >= tk_cstr_cap, 0)) tk_cstr_grow_slots();
    size_t n = (len > 0 && ptr) ? (size_t)len : 0;
    size_t off = tk_cstr_bused;
    if (__builtin_expect(n > tk_cstr_bcap - off, 0)) {
        if (n > TK_CSTR_MAX_BYTES || off > TK_CSTR_MAX_BYTES - n) {
            fprintf(stderr, "tektite: string arena byte limit exceeded\n");
            exit(1);
        }
        tk_cstr_grow_bytes(off + n);
    }
    if (n > 0) memcpy(tk_cstr_bytes + off, ptr, n);
    tk_cstr_bused = off + n;
    size_t id = tk_cstr_used++;
    tk_cstr_slots[id].ro_ptr = NULL;
    tk_cstr_slots[id].len = (int64_t)n;
    tk_cstr_slots[id].byte_off = off;
    return (int64_t)id;
}

TK_INLINE int64_t tk_cstr_len(int64_t id) {
    if (__builtin_expect(id <= 0 || (size_t)id >= tk_cstr_used, 0)) return 0;
    return tk_cstr_slots[id].len;
}

TK_INLINE int64_t tk_cstr_arena_mark(void) {
    return (int64_t)tk_cstr_used;
}

TK_INLINE int64_t tk_cstr_arena_reset(int64_t mark) {
    if (__builtin_expect(mark > 0 && (size_t)mark < tk_cstr_used, 1)) {
        size_t freed = tk_cstr_used - (size_t)mark;
        tk_cstr_bused = tk_cstr_slots[mark].byte_off;
        tk_cstr_used = (size_t)mark;
        return (int64_t)freed;
    }
    return 0;
}

TK_INLINE int64_t tk_cstr_persist(int64_t id) {
    return id;
}

TK_INLINE int64_t tk_cstr_eq(int64_t a, int64_t b) {
    if (a == b && a > 0) return 1;
    int64_t la, lb;
    const uint8_t* pa = tk_cstr_ptr(a, &la);
    const uint8_t* pb = tk_cstr_ptr(b, &lb);
    if (la != lb) return 0;
    return (la == 0 || memcmp(pa, pb, (size_t)la) == 0) ? 1 : 0;
}

TK_INLINE int64_t tk_cstr_cmp(int64_t a, int64_t b) {
    int64_t la, lb;
    const uint8_t* pa = tk_cstr_ptr(a, &la);
    const uint8_t* pb = tk_cstr_ptr(b, &lb);
    int64_t m = la < lb ? la : lb;
    int r = m > 0 ? memcmp(pa, pb, (size_t)m) : 0;
    if (r != 0) return r < 0 ? -1 : 1;
    return la < lb ? -1 : (la > lb ? 1 : 0);
}

TK_INLINE int64_t tk_cstr_byte_at(int64_t id, int64_t idx) {
    int64_t len;
    const uint8_t* p = tk_cstr_ptr(id, &len);
    if (__builtin_expect((uint64_t)idx < (uint64_t)len, 1)) return (int64_t)p[idx];
    return -1;
}

TK_INLINE int64_t tk_cstr_concat(int64_t a, int64_t b) {
    int64_t la, lb;
    (void)tk_cstr_ptr(a, &la);
    (void)tk_cstr_ptr(b, &lb);
    if (__builtin_expect(tk_cstr_used >= tk_cstr_cap, 0)) tk_cstr_grow_slots();
    size_t tot = (size_t)la + (size_t)lb;
    size_t off = tk_cstr_bused;
    if (__builtin_expect((size_t)la > TK_CSTR_MAX_BYTES || (size_t)lb > TK_CSTR_MAX_BYTES - (size_t)la || off > TK_CSTR_MAX_BYTES - tot, 0)) {
        fprintf(stderr, "tektite: string arena byte limit exceeded\n");
        exit(1);
    }
    if (__builtin_expect(off + tot > tk_cstr_bcap, 0)) tk_cstr_grow_bytes(off + tot);
    const uint8_t* pa = tk_cstr_ptr(a, &la);
    const uint8_t* pb = tk_cstr_ptr(b, &lb);
    if (la > 0) memcpy(tk_cstr_bytes + off, pa, (size_t)la);
    if (lb > 0) memcpy(tk_cstr_bytes + off + (size_t)la, pb, (size_t)lb);
    tk_cstr_bused = off + tot;
    size_t id = tk_cstr_used++;
    tk_cstr_slots[id].ro_ptr = NULL;
    tk_cstr_slots[id].len = (int64_t)tot;
    tk_cstr_slots[id].byte_off = off;
    return (int64_t)id;
}

TK_INLINE int64_t tk_cstr_slice(int64_t id, int64_t start, int64_t end) {
    int64_t len;
    (void)tk_cstr_ptr(id, &len);
    if (start < 0) start = 0;
    if (start > len) start = len;
    if (end < start) end = start;
    if (end > len) end = len;
    int64_t n = end - start;
    if (__builtin_expect(tk_cstr_used >= tk_cstr_cap, 0)) tk_cstr_grow_slots();
    size_t off = tk_cstr_bused;
    if (__builtin_expect((size_t)n > TK_CSTR_MAX_BYTES || off > TK_CSTR_MAX_BYTES - (size_t)n, 0)) {
        fprintf(stderr, "tektite: string arena byte limit exceeded\n");
        exit(1);
    }
    if (__builtin_expect(off + (size_t)n > tk_cstr_bcap, 0)) tk_cstr_grow_bytes(off + (size_t)n);
    const uint8_t* p = tk_cstr_ptr(id, &len);
    if (n > 0) memcpy(tk_cstr_bytes + off, p + start, (size_t)n);
    tk_cstr_bused = off + (size_t)n;
    size_t nid = tk_cstr_used++;
    tk_cstr_slots[nid].ro_ptr = NULL;
    tk_cstr_slots[nid].len = n;
    tk_cstr_slots[nid].byte_off = off;
    return (int64_t)nid;
}

static inline int64_t tk_cstr_find(int64_t hay, int64_t pat) {
    int64_t hl, pl;
    const uint8_t* hp = tk_cstr_ptr(hay, &hl);
    const uint8_t* pp = tk_cstr_ptr(pat, &pl);
    if (pl == 0) return 0;
    if (pl > hl) return -1;
    const uint8_t* cur = hp;
    const uint8_t* limit = hp + (hl - pl) + 1;
    uint8_t first = pp[0];
    while (cur < limit) {
        const uint8_t* hit = (const uint8_t*)memchr(cur, first, (size_t)(limit - cur));
        if (!hit) return -1;
        if (pl == 1 || memcmp(hit + 1, pp + 1, (size_t)(pl - 1)) == 0) return (int64_t)(hit - hp);
        cur = hit + 1;
    }
    return -1;
}

TK_INLINE int64_t tk_cstr_contains(int64_t hay, int64_t pat) {
    return tk_cstr_find(hay, pat) >= 0 ? 1 : 0;
}

static inline int64_t tk_cstr_count(int64_t hay, int64_t pat) {
    int64_t hl = 0, pl = 0;
    const uint8_t* hp = tk_cstr_ptr(hay, &hl);
    const uint8_t* pp = tk_cstr_ptr(pat, &pl);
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

TK_INLINE int64_t tk_cstr_starts_with(int64_t hay, int64_t pre) {
    int64_t hl, pl;
    const uint8_t* hp = tk_cstr_ptr(hay, &hl);
    const uint8_t* pp = tk_cstr_ptr(pre, &pl);
    return (pl <= hl && (pl == 0 || memcmp(hp, pp, (size_t)pl) == 0)) ? 1 : 0;
}

TK_INLINE int64_t tk_cstr_ends_with(int64_t hay, int64_t suf) {
    int64_t hl, sl;
    const uint8_t* hp = tk_cstr_ptr(hay, &hl);
    const uint8_t* sp = tk_cstr_ptr(suf, &sl);
    return (sl <= hl && (sl == 0 || memcmp(hp + hl - sl, sp, (size_t)sl) == 0)) ? 1 : 0;
}

TK_INLINE int64_t tk_cstr_from_i64(int64_t n) {
    uint8_t buf[24];
    size_t len = tk_fmt_i64(buf, n);
    return tk_cstr_new_utf8(buf, (int64_t)len);
}

static inline int64_t tk_cstr_from_f64_bits(int64_t bits) {
    double d = 0.0;
    memcpy(&d, &bits, 8);
    if (d != d) return tk_cstr_new_utf8((const uint8_t*)"NaN", 3);
    char buf[48];
    int n = snprintf(buf, sizeof(buf), "%.15g", d);
    if (n > 0 && (size_t)n < sizeof(buf)) {
        char* endp = NULL;
        double rt = strtod(buf, &endp);
        if (rt == d) return tk_cstr_new_utf8((const uint8_t*)buf, (int64_t)n);
    }
    n = snprintf(buf, sizeof(buf), "%.17g", d);
    if (n < 0) n = 0;
    if ((size_t)n >= sizeof(buf)) n = (int)(sizeof(buf) - 1);
    return tk_cstr_new_utf8((const uint8_t*)buf, (int64_t)n);
}

static inline int64_t tk_cstr_to_f64_bits(int64_t id, int64_t def_bits) {
    int64_t len = 0;
    const uint8_t* p = tk_cstr_ptr(id, &len);
    if (!p || len <= 0) return def_bits;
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

static inline int64_t tk_cstr_hash_i64(int64_t id) {
    int64_t len = 0;
    const uint8_t* p = tk_cstr_ptr(id, &len);
    uint64_t h = 0xcbf29ce484222325ULL;
    if (p && len > 0) {
        for (int64_t i = 0; i < len; i++) {
            h ^= (uint64_t)p[i];
            h *= 0x00000100000001b3ULL;
        }
    }
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccdULL;
    h ^= h >> 33;
    h *= 0xc4ceb9fe1a85ec53ULL;
    h ^= h >> 33;
    return (int64_t)h;
}

static inline int64_t tk_cstr_fmt_spec(int64_t val, int64_t kind, int64_t spec_id) {
    int64_t slen = 0;
    const uint8_t* sp = tk_cstr_ptr(spec_id, &slen);
    size_t i = 0, n = (sp && slen > 0) ? (size_t)slen : 0;
    char fill = ' ';
    char align = 0;
    if (n >= 2 && (sp[1] == '<' || sp[1] == '>' || sp[1] == '^')) {
        fill = (char)sp[0]; align = (char)sp[1]; i = 2;
    } else if (n >= 1 && (sp[0] == '<' || sp[0] == '>' || sp[0] == '^')) {
        align = (char)sp[0]; i = 1;
    }
    int zero_pad = 0;
    if (i < n && sp[i] == '0' && align == 0) { zero_pad = 1; fill = '0'; i++; }
    size_t width = 0;
    while (i < n && sp[i] >= '0' && sp[i] <= '9') {
        width = width * 10 + (size_t)(sp[i] - '0');
        if (width > 256) width = 256;
        i++;
    }
    int has_prec = 0;
    int prec = 6;
    if (i < n && sp[i] == '.') {
        has_prec = 1; prec = 0; i++;
        while (i < n && sp[i] >= '0' && sp[i] <= '9') {
            prec = prec * 10 + (int)(sp[i] - '0');
            if (prec > 15) prec = 15;
            i++;
        }
    }
    uint8_t ty = (i < n) ? sp[i] : 0;
    char body[320];
    size_t blen = 0;
    const uint8_t* str_p = NULL;
    int64_t str_n = 0;
    if (ty == 'f' || ty == 'F') {
        double d = 0.0;
        if (kind == 1) memcpy(&d, &val, 8); else d = (double)val;
        int w = snprintf(body, sizeof(body), "%.*f", prec, d);
        blen = (w > 0 && (size_t)w < sizeof(body)) ? (size_t)w : 0;
    } else if (ty == 'x' || ty == 'X') {
        int w = snprintf(body, sizeof(body), (ty == 'x') ? "%llx" : "%llX", (unsigned long long)(uint64_t)val);
        blen = (w > 0 && (size_t)w < sizeof(body)) ? (size_t)w : 0;
    } else if (ty == 'b') {
        uint64_t u = (uint64_t)val;
        if (u == 0) { body[0] = '0'; blen = 1; }
        else {
            char rev[65]; size_t r = 0;
            while (u > 0) { rev[r++] = (char)('0' + (u & 1ULL)); u >>= 1; }
            for (size_t k = 0; k < r; k++) body[k] = rev[r - 1 - k];
            blen = r;
        }
    } else if (ty == 'd') {
        blen = tk_fmt_i64((uint8_t*)body, val);
    } else if (kind == 1) {
        double d = 0.0; memcpy(&d, &val, 8);
        int w = has_prec ? snprintf(body, sizeof(body), "%.*f", prec, d) : snprintf(body, sizeof(body), "%.15g", d);
        blen = (w > 0 && (size_t)w < sizeof(body)) ? (size_t)w : 0;
    } else if (kind == 2) {
        str_p = tk_cstr_ptr(val, &str_n);
        blen = (str_p && str_n > 0) ? (size_t)str_n : 0;
    } else if (kind == 3) {
        const char* bs = val ? "true" : "false";
        blen = val ? 4 : 5;
        memcpy(body, bs, blen);
    } else {
        blen = tk_fmt_i64((uint8_t*)body, val);
    }
    const uint8_t* src_p = (kind == 2 && ty == 0) ? (str_p ? str_p : (const uint8_t*)"") : (const uint8_t*)body;
    if (width <= blen) return tk_cstr_new_utf8(src_p, (int64_t)blen);
    size_t pad = width - blen;
    char eff_align = align ? align : ((kind == 2 && ty == 0) ? '<' : '>');
    uint8_t out_buf[640];
    size_t total = blen + pad;
    if (total > sizeof(out_buf)) return tk_cstr_new_utf8(src_p, (int64_t)blen);
    if (zero_pad && eff_align == '>' && blen > 0 && src_p[0] == '-') {
        out_buf[0] = '-';
        memset(out_buf + 1, '0', pad);
        memcpy(out_buf + 1 + pad, src_p + 1, blen - 1);
    } else if (eff_align == '<') {
        memcpy(out_buf, src_p, blen);
        memset(out_buf + blen, (unsigned char)fill, pad);
    } else if (eff_align == '^') {
        size_t left = pad / 2, right = pad - left;
        memset(out_buf, (unsigned char)fill, left);
        memcpy(out_buf + left, src_p, blen);
        memset(out_buf + left + blen, (unsigned char)fill, right);
    } else {
        memset(out_buf, (unsigned char)fill, pad);
        memcpy(out_buf + pad, src_p, blen);
    }
    return tk_cstr_new_utf8(out_buf, (int64_t)total);
}

TK_INLINE int64_t tk_cstr_from_bool(int64_t b) {
    return b ? tk_cstr_new_utf8((const uint8_t*)"true", 4) : tk_cstr_new_utf8((const uint8_t*)"false", 5);
}

static inline int64_t tk_cstr_parse_i64(int64_t id) {
    int64_t len;
    const uint8_t* p = tk_cstr_ptr(id, &len);
    int64_t i = 0;
    while (i < len && (p[i] == ' ' || p[i] == '\t' || p[i] == '\n' || p[i] == '\r')) i++;
    int neg = 0;
    if (i < len && (p[i] == '-' || p[i] == '+')) { neg = (p[i] == '-'); i++; }
    uint64_t acc = 0;
    while (i < len && p[i] >= '0' && p[i] <= '9') {
        acc = acc * 10ULL + (uint64_t)(p[i] - '0');
        i++;
    }
    return neg ? (int64_t)(0ULL - acc) : (int64_t)acc;
}

static inline int64_t tk_cstr_print(int64_t id) {
    int64_t len;
    const uint8_t* p = tk_cstr_ptr(id, &len);
    if (len > 0) (void)fwrite(p, 1, (size_t)len, stdout);
    fputc('\n', stdout);
    return 0;
}

static inline int64_t tk_cstr_stdout_write(int64_t id) {
    int64_t len;
    const uint8_t* p = tk_cstr_ptr(id, &len);
    if (len > 0) (void)fwrite(p, 1, (size_t)len, stdout);
    return len;
}

static inline int64_t tk_cstr_stdout_flush(void) {
    fflush(stdout);
    return 0;
}

static inline int64_t tk_csbuf_begin(void) { tk_csbuf_len = 0; return 0; }
static inline int64_t tk_csbuf_push_str(int64_t id) {
    int64_t len;
    const uint8_t* p = tk_cstr_ptr(id, &len);
    if (len > 0) {
        if (tk_csbuf_len + (size_t)len > tk_csbuf_cap) tk_csbuf_grow(tk_csbuf_len + (size_t)len);
        memcpy(tk_csbuf_data + tk_csbuf_len, p, (size_t)len);
        tk_csbuf_len += (size_t)len;
    }
    return (int64_t)tk_csbuf_len;
}
static inline int64_t tk_csbuf_push_i64(int64_t n) {
    if (tk_csbuf_len + 24 > tk_csbuf_cap) tk_csbuf_grow(tk_csbuf_len + 24);
    tk_csbuf_len += tk_fmt_i64(tk_csbuf_data + tk_csbuf_len, n);
    return (int64_t)tk_csbuf_len;
}
static inline int64_t tk_csbuf_push_bool(int64_t b) {
    const char* s = b ? "true" : "false";
    size_t n = b ? 4 : 5;
    if (tk_csbuf_len + n > tk_csbuf_cap) tk_csbuf_grow(tk_csbuf_len + n);
    memcpy(tk_csbuf_data + tk_csbuf_len, s, n);
    tk_csbuf_len += n;
    return (int64_t)tk_csbuf_len;
}
static inline int64_t tk_csbuf_finish(void) {
    return tk_cstr_new_utf8(tk_csbuf_data, (int64_t)tk_csbuf_len);
}
static inline int64_t tk_csbuf_write_stdout(void) {
    if (tk_csbuf_len > 0) (void)fwrite(tk_csbuf_data, 1, tk_csbuf_len, stdout);
    return (int64_t)tk_csbuf_len;
}

#define tk_rt_str_intern tk_cstr_intern_ro
#define tk_rt_str_new_utf8 tk_cstr_new_utf8
#define tk_rt_str_len tk_cstr_len
#define tk_rt_str_eq tk_cstr_eq
#define tk_rt_str_cmp tk_cstr_cmp
#define tk_rt_str_concat tk_cstr_concat
#define tk_rt_str_slice tk_cstr_slice
#define tk_rt_str_byte_at tk_cstr_byte_at
#define tk_rt_str_contains tk_cstr_contains
#define tk_rt_str_count tk_cstr_count
#define tk_rt_str_starts_with tk_cstr_starts_with
#define tk_rt_str_ends_with tk_cstr_ends_with
#define tk_rt_str_find tk_cstr_find
#define tk_rt_str_from_i64 tk_cstr_from_i64
#define tk_rt_str_from_f64_bits tk_cstr_from_f64_bits
#define tk_rt_str_to_f64_bits tk_cstr_to_f64_bits
#define tk_rt_str_hash_i64 tk_cstr_hash_i64
#define tk_rt_str_fmt_spec tk_cstr_fmt_spec
#define tk_rt_str_from_bool tk_cstr_from_bool
#define tk_rt_str_parse_i64 tk_cstr_parse_i64
#define tk_rt_str_print tk_cstr_print
#define tk_rt_stdout_write tk_cstr_stdout_write
#define tk_rt_stdout_flush tk_cstr_stdout_flush
#define tk_rt_str_arena_mark tk_cstr_arena_mark
#define tk_rt_str_arena_reset tk_cstr_arena_reset
#define tk_rt_str_persist tk_cstr_persist
#define tk_rt_sbuf_begin tk_csbuf_begin
#define tk_rt_sbuf_push_str tk_csbuf_push_str
#define tk_rt_sbuf_push_i64 tk_csbuf_push_i64
#define tk_rt_sbuf_push_bool tk_csbuf_push_bool
#define tk_rt_sbuf_finish tk_csbuf_finish
#define tk_rt_sbuf_write_stdout tk_csbuf_write_stdout
