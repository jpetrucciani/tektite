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
extern int64_t tk_rt_crypto_aead_seal_raw(int64_t alg, const uint8_t* key, int64_t key_len, const uint8_t* nonce, int64_t nonce_len, const uint8_t* aad, int64_t aad_len, const uint8_t* pt, int64_t pt_len, uint8_t* ct_dst);
extern int64_t tk_rt_crypto_aead_open_raw(int64_t alg, const uint8_t* key, int64_t key_len, const uint8_t* nonce, int64_t nonce_len, const uint8_t* aad, int64_t aad_len, const uint8_t* ct, int64_t ct_len, uint8_t* pt_dst);
extern int64_t tk_rt_crypto_chacha20_xor_raw(const uint8_t* key, int64_t key_len, const uint8_t* nonce, int64_t nonce_len, int64_t counter, const uint8_t* inp, int64_t in_len, uint8_t* out_dst);
extern int64_t tk_rt_crypto_poly1305_mac_raw(const uint8_t* key, int64_t key_len, const uint8_t* msg, int64_t msg_len, uint8_t* tag_dst);

extern int64_t tk_rt_tls_write_raw(int64_t handle, const uint8_t* src, int64_t len);
extern int64_t tk_rt_tls_read_raw(int64_t handle, uint8_t* dst, int64_t cap);

static TK_NOINLINE void tk_secure_zero(void* ptr, size_t n) {
    volatile uint8_t* p = (volatile uint8_t*)ptr;
    for (size_t i = 0; i < n; i++) p[i] = 0;
}

static TK_NOINLINE int64_t tk_buf_append_checked(int64_t h, const uint8_t* src, int64_t n) {
    TkBuf* b = tk_buf_lookup(h);
    if (!b || n < 0 || b->len > INT64_MAX - n) return 0;
    if (b->len + n > b->cap) tk_buf_grow(b, b->len + n);
    if (n > 0) memcpy(b->ptr + b->len, src, (size_t)n);
    b->len += n;
    return 1;
}

static TK_NOINLINE int64_t tk_crypto_random_buf(int64_t out_h, int64_t nbytes) {
    TkBuf* ob = tk_buf_lookup(out_h);
    if (!ob || nbytes < 0 || nbytes > (64LL << 20)) return 0;
    if (nbytes == 0) return 1;
    if (ob->len > INT64_MAX - nbytes) return 0;
    if (ob->len + nbytes > ob->cap) tk_buf_grow(ob, ob->len + nbytes);
    int64_t ok = tk_rt_crypto_random_raw(ob->ptr + ob->len, nbytes);
    if (ok == 1) ob->len += nbytes;
    return ok;
}

static TK_NOINLINE int64_t tk_crypto_ct_eq_buf(int64_t a_h, int64_t b_h) {
    TkBuf* a = tk_buf_lookup(a_h);
    TkBuf* b = tk_buf_lookup(b_h);
    if (!a || !b) return 0;
    return tk_rt_crypto_ct_eq_raw(a->ptr, a->len, b->ptr, b->len);
}

static TK_NOINLINE int64_t tk_crypto_sha256_buf(int64_t in_h, int64_t out_h) {
    TkBuf* ib = tk_buf_lookup(in_h);
    if (!ib || !tk_buf_lookup(out_h)) return 0;
    uint8_t digest[32];
    int64_t ok = (tk_rt_crypto_sha256_raw(ib->ptr, ib->len, digest) == 32)
        ? tk_buf_append_checked(out_h, digest, 32)
        : 0;
    tk_secure_zero(digest, sizeof(digest));
    return ok == 1 ? 32 : 0;
}

static TK_NOINLINE int64_t tk_crypto_sha512_buf(int64_t in_h, int64_t out_h) {
    TkBuf* ib = tk_buf_lookup(in_h);
    if (!ib || !tk_buf_lookup(out_h)) return 0;
    uint8_t digest[64];
    int64_t ok = (tk_rt_crypto_sha512_raw(ib->ptr, ib->len, digest) == 64)
        ? tk_buf_append_checked(out_h, digest, 64)
        : 0;
    tk_secure_zero(digest, sizeof(digest));
    return ok == 1 ? 64 : 0;
}

static TK_NOINLINE int64_t tk_crypto_sha3_256_buf(int64_t in_h, int64_t out_h) {
    TkBuf* ib = tk_buf_lookup(in_h);
    if (!ib || !tk_buf_lookup(out_h)) return 0;
    uint8_t digest[32];
    int64_t ok = (tk_rt_crypto_sha3_256_raw(ib->ptr, ib->len, digest) == 32)
        ? tk_buf_append_checked(out_h, digest, 32)
        : 0;
    tk_secure_zero(digest, sizeof(digest));
    return ok == 1 ? 32 : 0;
}

static TK_NOINLINE int64_t tk_crypto_hmac_sha256_buf(int64_t key_h, int64_t msg_h, int64_t out_h) {
    TkBuf* kb = tk_buf_lookup(key_h);
    TkBuf* mb = tk_buf_lookup(msg_h);
    if (!kb || !mb || !tk_buf_lookup(out_h)) return 0;
    uint8_t mac[32];
    int64_t ok = (tk_rt_crypto_hmac_sha256_raw(kb->ptr, kb->len, mb->ptr, mb->len, mac) == 32)
        ? tk_buf_append_checked(out_h, mac, 32)
        : 0;
    tk_secure_zero(mac, sizeof(mac));
    return ok == 1 ? 32 : 0;
}

static TK_NOINLINE int64_t tk_crypto_x25519_keygen(int64_t sk_h, int64_t pk_h) {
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

static TK_NOINLINE int64_t tk_crypto_x25519_public(int64_t sk_h, int64_t pk_h) {
    TkBuf* sb = tk_buf_lookup(sk_h);
    if (!sb || !tk_buf_lookup(pk_h)) return 0;
    uint8_t pk[32];
    if (tk_rt_crypto_x25519_public_raw(sb->ptr, sb->len, pk) != 1) return 0;
    return tk_buf_append_checked(pk_h, pk, 32);
}

static TK_NOINLINE int64_t tk_crypto_x25519_dh(int64_t sk_h, int64_t peer_pk_h, int64_t ss_h) {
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

static TK_NOINLINE int64_t tk_crypto_mlkem768_keygen(int64_t dk_h, int64_t ek_h) {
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

static TK_NOINLINE int64_t tk_crypto_mlkem768_encaps(int64_t ek_h, int64_t ct_h, int64_t ss_h) {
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

static TK_NOINLINE int64_t tk_crypto_mlkem768_decaps(int64_t dk_h, int64_t ct_h, int64_t ss_h) {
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

static TK_NOINLINE int64_t tk_crypto_ed25519_keygen(int64_t seed_h, int64_t pk_h) {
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

static TK_NOINLINE int64_t tk_crypto_ed25519_public(int64_t seed_h, int64_t pk_h) {
    TkBuf* sb = tk_buf_lookup(seed_h);
    if (!sb || !tk_buf_lookup(pk_h)) return 0;
    uint8_t pk[32];
    if (tk_rt_crypto_ed25519_public_raw(sb->ptr, sb->len, pk) != 1) return 0;
    return tk_buf_append_checked(pk_h, pk, 32);
}

static TK_NOINLINE int64_t tk_crypto_ed25519_sign(int64_t seed_h, int64_t msg_h, int64_t sig_h) {
    TkBuf* sb = tk_buf_lookup(seed_h);
    TkBuf* mb = tk_buf_lookup(msg_h);
    if (!sb || !mb || !tk_buf_lookup(sig_h)) return 0;
    uint8_t sig[64];
    if (tk_rt_crypto_ed25519_sign_raw(sb->ptr, sb->len, mb->ptr, mb->len, sig) != 1) return 0;
    return tk_buf_append_checked(sig_h, sig, 64);
}

static TK_NOINLINE int64_t tk_crypto_ed25519_verify(int64_t pk_h, int64_t msg_h, int64_t sig_h) {
    TkBuf* pb = tk_buf_lookup(pk_h);
    TkBuf* mb = tk_buf_lookup(msg_h);
    TkBuf* sg = tk_buf_lookup(sig_h);
    if (!pb || !mb || !sg) return 0;
    return tk_rt_crypto_ed25519_verify_raw(pb->ptr, pb->len, mb->ptr, mb->len, sg->ptr, sg->len);
}

static TK_NOINLINE int64_t tk_crypto_aead_seal(int64_t alg, int64_t key_h, int64_t nonce_h, int64_t aad_h, int64_t pt_h, int64_t ct_h) {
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

static TK_NOINLINE int64_t tk_crypto_aead_open(int64_t alg, int64_t key_h, int64_t nonce_h, int64_t aad_h, int64_t ct_h, int64_t pt_h) {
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

static TK_NOINLINE int64_t tk_crypto_chacha20_xor(int64_t key_h, int64_t nonce_h, int64_t counter, int64_t in_h, int64_t out_h) {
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

static TK_NOINLINE int64_t tk_crypto_poly1305_mac(int64_t key_h, int64_t msg_h, int64_t tag_h) {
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

static TK_NOINLINE int64_t tk_tls_write_buf(int64_t handle, int64_t buf_h, int64_t off, int64_t len) {
    TkBuf* b = tk_buf_lookup(buf_h);
    if (!b || off < 0 || len < 0 || off > b->len || len > b->len - off) return -1;
    if (len == 0) return 0;
    return tk_rt_tls_write_raw(handle, b->ptr + off, len);
}

static TK_NOINLINE int64_t tk_tls_read_buf(int64_t handle, int64_t buf_h, int64_t max_bytes) {
    TkBuf* b = tk_buf_lookup(buf_h);
    if (!b || max_bytes <= 0) return -1;
    int64_t cap = max_bytes > (16LL << 20) ? (16LL << 20) : max_bytes;
    if (b->len > INT64_MAX - cap) return -1;
    if (b->len + cap > b->cap) tk_buf_grow(b, b->len + cap);
    int64_t n = tk_rt_tls_read_raw(handle, b->ptr + b->len, cap);
    if (n > 0) b->len += n;
    return n;
}
