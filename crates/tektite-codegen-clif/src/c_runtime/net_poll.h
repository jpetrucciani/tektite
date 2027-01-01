/* Tektite C11 Native Networking & Multiplexed Poller (`epoll`/`kqueue`/`WSAPoll`).
 * Compiled once in a dedicated parallel runtime shard under sharded C11 builds
 * (avoiding 9 POSIX network headers + 1,550 lines of cold code in every user shard).
 */
#ifdef _WIN32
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
#elif !defined(__wasm__)
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/time.h>
#include <arpa/inet.h>
#include <netinet/tcp.h>
#include <netdb.h>
#include <poll.h>
#ifdef __linux__
#include <sys/epoll.h>
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__) || defined(__DragonFly__)
#include <sys/event.h>
#endif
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

#ifdef _WIN32
TK_COLD_RT_DEF int64_t tk_net_tcp_set_timeout(int64_t fd, int64_t timeout_ms) {
    if (fd < 0) return 0;
    DWORD ms = timeout_ms > 0 ? (DWORD)(timeout_ms > 2147483647LL ? 2147483647LL : timeout_ms) : 0;
    (void)setsockopt((SOCKET)fd, SOL_SOCKET, SO_RCVTIMEO, (const char*)&ms, (int)sizeof(ms));
    (void)setsockopt((SOCKET)fd, SOL_SOCKET, SO_SNDTIMEO, (const char*)&ms, (int)sizeof(ms));
    return 1;
}

#ifdef TK_HAS_RT_DROP
TK_COLD_RT_DEF int64_t tk_net_unix_connect(int64_t path_id, int64_t timeout_ms) {
    (void)path_id;
    (void)timeout_ms;
    return -1;
}

TK_COLD_RT_DEF int64_t tk_net_tcp_connect(int64_t host_id, int64_t port, int64_t timeout_ms) {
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

TK_COLD_RT_DEF int64_t tk_net_tcp_listen(int64_t host_id, int64_t port, int64_t backlog) {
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

TK_COLD_RT_DEF int64_t tk_net_tcp_accept(int64_t listen_fd, int64_t timeout_ms) {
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

TK_COLD_RT_DEF int64_t tk_net_read_buf(int64_t fd, int64_t buf_h, int64_t max_bytes) {
    if (fd < 0 || max_bytes <= 0 || max_bytes > (64LL << 20)) return -1;
    TkBuf* b = tk_buf_lookup(buf_h);
    if (!b) return -1;
    if (max_bytes > b->cap - b->len) tk_buf_grow(b, b->len + max_bytes);
    int n = recv((SOCKET)fd, (char*)(b->ptr + b->len), (int)max_bytes, 0);
    if (n < 0) return -1;
    b->len += (int64_t)n;
    return (int64_t)n;
}

TK_COLD_RT_DEF int64_t tk_net_write_buf(int64_t fd, int64_t buf_h, int64_t off, int64_t len) {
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

TK_COLD_RT_DEF int64_t tk_net_close(int64_t fd) {
    if (fd >= 0) closesocket((SOCKET)fd);
    return 0;
}

TK_COLD_RT_DEF int64_t tk_net_shutdown_write(int64_t fd) {
    if (fd >= 0) (void)shutdown((SOCKET)fd, SD_SEND);
    return 0;
}

TK_COLD_RT_DEF int64_t tk_net_udp_socket(int64_t ipv6) {
    tk_wsa_init();
    SOCKET s = socket(ipv6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0);
    return s == INVALID_SOCKET ? -1 : (int64_t)s;
}

#ifdef TK_HAS_RT_DROP
TK_COLD_RT_DEF int64_t tk_net_udp_bind(int64_t host_id, int64_t port) {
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

TK_COLD_RT_DEF int64_t tk_net_udp_send_to(int64_t fd, int64_t host_id, int64_t port, int64_t buf_h, int64_t off, int64_t len) {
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

TK_COLD_RT_DEF int64_t tk_net_udp_recv(int64_t fd, int64_t buf_h, int64_t max_bytes, int64_t timeout_ms) {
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

TK_COLD_RT_DEF int64_t tk_net_poll2(int64_t fd1, int64_t fd2, int64_t timeout_ms) {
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

TK_COLD_RT_DEF int64_t tk_net_peer_ip(int64_t fd) {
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

TK_COLD_RT_DEF int64_t tk_net_socket_fd(int64_t fd) {
    return fd >= 0 ? fd : -1;
}

TK_COLD_RT_DEF int64_t tk_net_tcp_port(int64_t fd) {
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

#ifdef TK_HAS_RT_DROP
TK_COLD_RT_DEF int64_t tk_net_tcp_listen_reuseport(int64_t host_id, int64_t port, int64_t backlog) {
    return tk_net_tcp_listen(host_id, port, backlog);
}
#endif

TK_COLD_RT_DEF int64_t tk_net_set_nonblock(int64_t fd, int64_t nonblock) {
    if (fd < 0) return 0;
    u_long mode = nonblock ? 1 : 0;
    return ioctlsocket((SOCKET)fd, FIONBIO, &mode) == 0 ? 1 : 0;
}

TK_COLD_RT_DEF int64_t tk_net_tcp_accept_nb(int64_t listen_fd) {
    if (listen_fd < 0) return -1;
    SOCKET c = accept((SOCKET)listen_fd, NULL, NULL);
    if (c == INVALID_SOCKET) {
        int err = WSAGetLastError();
        if (err == WSAEWOULDBLOCK) return -2;
        return -1;
    }
    u_long mode = 1;
    (void)ioctlsocket(c, FIONBIO, &mode);
    BOOL one = TRUE;
    (void)setsockopt(c, IPPROTO_TCP, TCP_NODELAY, (const char*)&one, sizeof(one));
    return (int64_t)c;
}

TK_COLD_RT_DEF int64_t tk_net_read_buf_nb(int64_t fd, int64_t buf_h, int64_t max_bytes) {
    if (fd < 0 || max_bytes <= 0 || max_bytes > (64LL << 20)) return -1;
    TkBuf* b = tk_buf_lookup(buf_h);
    if (!b) return -1;
    if (max_bytes > b->cap - b->len) tk_buf_grow(b, b->len + max_bytes);
    int n = recv((SOCKET)fd, (char*)(b->ptr + b->len), (int)max_bytes, 0);
    if (n < 0) {
        int err = WSAGetLastError();
        if (err == WSAEWOULDBLOCK) return -2;
        return -1;
    }
    b->len += (int64_t)n;
    return (int64_t)n;
}

TK_COLD_RT_DEF int64_t tk_net_write_buf_nb(int64_t fd, int64_t buf_h, int64_t off, int64_t len) {
    if (fd < 0) return -1;
    TkBuf* b = tk_buf_lookup(buf_h);
    if (!b) return -1;
    if (off < 0 || len <= 0 || off >= b->len) return 0;
    int64_t avail = b->len - off;
    int64_t rem = len < avail ? len : avail;
    if (rem > (1LL << 30)) rem = (1LL << 30);
    int n = send((SOCKET)fd, (const char*)(b->ptr + off), (int)rem, 0);
    if (n < 0) {
        int err = WSAGetLastError();
        if (err == WSAEWOULDBLOCK) return -2;
        return -1;
    }
    return (int64_t)n;
}

typedef struct {
    int64_t fd;
    int64_t token;
    int64_t events;
} TkWinPollEntry;

typedef struct {
    uint64_t gen;
    int alive;
    TkWinPollEntry* entries;
    int64_t len;
    int64_t cap;
} TkWinPollSlot;

#define TK_WIN_POLL_SLOTS 4096
static TkWinPollSlot tk_win_poll_slots[TK_WIN_POLL_SLOTS];
static SRWLOCK tk_win_poll_mu = SRWLOCK_INIT;

TK_COLD_RT_DEF int64_t tk_net_poll_new(void) {
    tk_wsa_init();
    AcquireSRWLockExclusive(&tk_win_poll_mu);
    for (int64_t i = 1; i < TK_WIN_POLL_SLOTS; i++) {
        if (!tk_win_poll_slots[i].alive) {
            uint64_t g = tk_win_poll_slots[i].gen + 1;
            if (g == 0) g = 1;
            tk_win_poll_slots[i].gen = g;
            tk_win_poll_slots[i].alive = 1;
            tk_win_poll_slots[i].len = 0;
            ReleaseSRWLockExclusive(&tk_win_poll_mu);
            return (int64_t)((g << 16) | (uint64_t)i);
        }
    }
    ReleaseSRWLockExclusive(&tk_win_poll_mu);
    return -1;
}

TK_COLD_RT_DEF int64_t tk_net_poll_add(int64_t poller, int64_t fd, int64_t token, int64_t events) {
    if (poller <= 0 || fd < 0) return 0;
    uint64_t idx = (uint64_t)poller & 0xFFFFULL;
    uint64_t g = (uint64_t)poller >> 16;
    if (idx == 0 || idx >= TK_WIN_POLL_SLOTS || g == 0) return 0;
    (void)tk_net_set_nonblock(fd, 1);
    AcquireSRWLockExclusive(&tk_win_poll_mu);
    TkWinPollSlot* s = &tk_win_poll_slots[idx];
    if (!s->alive || s->gen != g) { ReleaseSRWLockExclusive(&tk_win_poll_mu); return 0; }
    for (int64_t i = 0; i < s->len; i++) {
        if (s->entries[i].fd == fd) {
            s->entries[i].token = token;
            s->entries[i].events = events;
            ReleaseSRWLockExclusive(&tk_win_poll_mu);
            return 1;
        }
    }
    if (s->len >= s->cap) {
        int64_t nc = s->cap > 0 ? s->cap * 2 : 32;
        TkWinPollEntry* ne = (TkWinPollEntry*)realloc(s->entries, (size_t)nc * sizeof(TkWinPollEntry));
        if (!ne) { ReleaseSRWLockExclusive(&tk_win_poll_mu); return 0; }
        s->entries = ne;
        s->cap = nc;
    }
    s->entries[s->len].fd = fd;
    s->entries[s->len].token = token;
    s->entries[s->len].events = events;
    s->len++;
    ReleaseSRWLockExclusive(&tk_win_poll_mu);
    return 1;
}

TK_COLD_RT_DEF int64_t tk_net_poll_mod(int64_t poller, int64_t fd, int64_t token, int64_t events) {
    if (poller <= 0 || fd < 0) return 0;
    uint64_t idx = (uint64_t)poller & 0xFFFFULL;
    uint64_t g = (uint64_t)poller >> 16;
    if (idx == 0 || idx >= TK_WIN_POLL_SLOTS || g == 0) return 0;
    AcquireSRWLockExclusive(&tk_win_poll_mu);
    TkWinPollSlot* s = &tk_win_poll_slots[idx];
    if (!s->alive || s->gen != g) { ReleaseSRWLockExclusive(&tk_win_poll_mu); return 0; }
    for (int64_t i = 0; i < s->len; i++) {
        if (s->entries[i].fd == fd) {
            s->entries[i].token = token;
            s->entries[i].events = events;
            ReleaseSRWLockExclusive(&tk_win_poll_mu);
            return 1;
        }
    }
    ReleaseSRWLockExclusive(&tk_win_poll_mu);
    return 0;
}

TK_COLD_RT_DEF int64_t tk_net_poll_del(int64_t poller, int64_t fd) {
    if (poller <= 0 || fd < 0) return 0;
    uint64_t idx = (uint64_t)poller & 0xFFFFULL;
    uint64_t g = (uint64_t)poller >> 16;
    if (idx == 0 || idx >= TK_WIN_POLL_SLOTS || g == 0) return 0;
    AcquireSRWLockExclusive(&tk_win_poll_mu);
    TkWinPollSlot* s = &tk_win_poll_slots[idx];
    if (!s->alive || s->gen != g) { ReleaseSRWLockExclusive(&tk_win_poll_mu); return 0; }
    for (int64_t i = 0; i < s->len; i++) {
        if (s->entries[i].fd == fd) {
            s->entries[i] = s->entries[s->len - 1];
            s->len--;
            ReleaseSRWLockExclusive(&tk_win_poll_mu);
            return 1;
        }
    }
    ReleaseSRWLockExclusive(&tk_win_poll_mu);
    return 0;
}

TK_COLD_RT_DEF int64_t tk_net_poll_wait(int64_t poller, int64_t out_tokens_h, int64_t out_events_h, int64_t max_events, int64_t timeout_ms) {
    TkArr* tok_a = tk_arr_lookup(out_tokens_h);
    TkArr* ev_a = tk_arr_lookup(out_events_h);
    if (tok_a) tok_a->len = 0;
    if (ev_a) ev_a->len = 0;
    if (poller <= 0 || !tok_a || !ev_a) return -1;
    uint64_t idx = (uint64_t)poller & 0xFFFFULL;
    uint64_t g = (uint64_t)poller >> 16;
    if (idx == 0 || idx >= TK_WIN_POLL_SLOTS || g == 0) return -1;
    int64_t limit = max_events < 1 ? 1 : (max_events > 4096 ? 4096 : max_events);
    AcquireSRWLockExclusive(&tk_win_poll_mu);
    TkWinPollSlot* s = &tk_win_poll_slots[idx];
    if (!s->alive || s->gen != g) { ReleaseSRWLockExclusive(&tk_win_poll_mu); return -1; }
    int64_t nent = s->len;
    TkWinPollEntry* snap = NULL;
    if (nent > 0) {
        snap = (TkWinPollEntry*)malloc((size_t)nent * sizeof(TkWinPollEntry));
        if (snap) memcpy(snap, s->entries, (size_t)nent * sizeof(TkWinPollEntry));
    }
    ReleaseSRWLockExclusive(&tk_win_poll_mu);
    if (nent == 0) {
        if (timeout_ms > 0) Sleep((DWORD)(timeout_ms > 2147483647LL ? 2147483647LL : timeout_ms));
        return 0;
    }
    if (!snap) return -1;
    WSAPOLLFD* pfds = (WSAPOLLFD*)malloc((size_t)nent * sizeof(WSAPOLLFD));
    if (!pfds) { free(snap); return -1; }
    for (int64_t i = 0; i < nent; i++) {
        pfds[i].fd = (SOCKET)snap[i].fd;
        SHORT evm = 0;
        if (snap[i].events & 1) evm |= POLLIN;
        if (snap[i].events & 2) evm |= POLLOUT;
        pfds[i].events = evm;
        pfds[i].revents = 0;
    }
    INT tms = timeout_ms < 0 ? -1 : (timeout_ms > 2147483647LL ? 2147483647 : (INT)timeout_ms);
    int r = WSAPoll(pfds, (ULONG)nent, tms);
    if (r <= 0) { free(pfds); free(snap); return r < 0 ? -1 : 0; }
    int64_t out_n = 0;
    for (int64_t i = 0; i < nent && out_n < limit; i++) {
        if (pfds[i].revents != 0) {
            int64_t mask = 0;
            if (pfds[i].revents & POLLIN) mask |= 1;
            if (pfds[i].revents & POLLOUT) mask |= 2;
            if (pfds[i].revents & (POLLERR | POLLHUP | POLLNVAL)) mask |= 4;
            tk_arr_push_ptr(tok_a, snap[i].token);
            tk_arr_push_ptr(ev_a, mask);
            out_n++;
        }
    }
    free(pfds);
    free(snap);
    return out_n;
}

TK_COLD_RT_DEF int64_t tk_net_poll_free(int64_t poller) {
    if (poller <= 0) return 0;
    uint64_t idx = (uint64_t)poller & 0xFFFFULL;
    uint64_t g = (uint64_t)poller >> 16;
    if (idx == 0 || idx >= TK_WIN_POLL_SLOTS || g == 0) return 0;
    AcquireSRWLockExclusive(&tk_win_poll_mu);
    TkWinPollSlot* s = &tk_win_poll_slots[idx];
    if (!s->alive || s->gen != g) { ReleaseSRWLockExclusive(&tk_win_poll_mu); return 0; }
    s->alive = 0;
    s->len = 0;
    if (s->entries) { free(s->entries); s->entries = NULL; s->cap = 0; }
    ReleaseSRWLockExclusive(&tk_win_poll_mu);
    return 1;
}
#elif defined(__wasm__)
TK_COLD_RT_DEF int64_t tk_net_tcp_set_timeout(int64_t fd, int64_t ms) { (void)fd; (void)ms; return 0; }
TK_COLD_RT_DEF int64_t tk_net_unix_connect(int64_t p, int64_t ms) { (void)p; (void)ms; return -1; }
TK_COLD_RT_DEF int64_t tk_net_tcp_connect(int64_t h, int64_t p, int64_t ms) { (void)h; (void)p; (void)ms; return -1; }
TK_COLD_RT_DEF int64_t tk_net_tcp_listen(int64_t h, int64_t p, int64_t bl) { (void)h; (void)p; (void)bl; return -1; }
TK_COLD_RT_DEF int64_t tk_net_tcp_accept(int64_t fd, int64_t ms) { (void)fd; (void)ms; return -1; }
TK_COLD_RT_DEF int64_t tk_net_read_buf(int64_t fd, int64_t bh, int64_t mx) { (void)fd; (void)bh; (void)mx; return -1; }
TK_COLD_RT_DEF int64_t tk_net_write_buf(int64_t fd, int64_t bh, int64_t off, int64_t len) { (void)fd; (void)bh; (void)off; (void)len; return -1; }
TK_COLD_RT_DEF int64_t tk_net_close(int64_t fd) { (void)fd; return 0; }
TK_COLD_RT_DEF int64_t tk_net_shutdown_write(int64_t fd) { (void)fd; return 0; }
TK_COLD_RT_DEF int64_t tk_net_udp_socket(int64_t ipv6) { (void)ipv6; return -1; }
TK_COLD_RT_DEF int64_t tk_net_udp_bind(int64_t h, int64_t p) { (void)h; (void)p; return -1; }
TK_COLD_RT_DEF int64_t tk_net_udp_send_to(int64_t fd, int64_t h, int64_t p, int64_t bh, int64_t off, int64_t len) { (void)fd; (void)h; (void)p; (void)bh; (void)off; (void)len; return -1; }
TK_COLD_RT_DEF int64_t tk_net_udp_recv(int64_t fd, int64_t bh, int64_t mx, int64_t ms) { (void)fd; (void)bh; (void)mx; (void)ms; return -1; }
TK_COLD_RT_DEF int64_t tk_net_poll2(int64_t f1, int64_t f2, int64_t ms) { (void)f1; (void)f2; (void)ms; return -1; }
TK_COLD_RT_DEF int64_t tk_net_peer_ip(int64_t fd) { (void)fd; return 0; }
TK_COLD_RT_DEF int64_t tk_net_socket_fd(int64_t fd) { return fd; }
TK_COLD_RT_DEF int64_t tk_net_tcp_port(int64_t fd) { (void)fd; return 0; }
TK_COLD_RT_DEF int64_t tk_net_tcp_listen_reuseport(int64_t h, int64_t p, int64_t bl) { (void)h; (void)p; (void)bl; return -1; }
TK_COLD_RT_DEF int64_t tk_net_set_nonblock(int64_t fd, int64_t nb) { (void)fd; (void)nb; return 0; }
TK_COLD_RT_DEF int64_t tk_net_tcp_accept_nb(int64_t fd) { (void)fd; return -1; }
TK_COLD_RT_DEF int64_t tk_net_read_buf_nb(int64_t fd, int64_t bh, int64_t mx) { (void)fd; (void)bh; (void)mx; return -1; }
TK_COLD_RT_DEF int64_t tk_net_write_buf_nb(int64_t fd, int64_t bh, int64_t off, int64_t len) { (void)fd; (void)bh; (void)off; (void)len; return -1; }
TK_COLD_RT_DEF int64_t tk_net_poll_new(void) { return -1; }
TK_COLD_RT_DEF int64_t tk_net_poll_add(int64_t p, int64_t fd, int64_t tok, int64_t ev) { (void)p; (void)fd; (void)tok; (void)ev; return -1; }
TK_COLD_RT_DEF int64_t tk_net_poll_mod(int64_t p, int64_t fd, int64_t tok, int64_t ev) { (void)p; (void)fd; (void)tok; (void)ev; return -1; }
TK_COLD_RT_DEF int64_t tk_net_poll_del(int64_t p, int64_t fd) { (void)p; (void)fd; return -1; }
TK_COLD_RT_DEF int64_t tk_net_poll_wait(int64_t p, int64_t ot, int64_t oe, int64_t mx, int64_t ms) { (void)p; (void)ot; (void)oe; (void)mx; (void)ms; return -1; }
TK_COLD_RT_DEF int64_t tk_net_poll_free(int64_t p) { (void)p; return 0; }
#else
TK_COLD_RT_DEF int64_t tk_net_tcp_set_timeout(int64_t fd, int64_t timeout_ms) {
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
TK_COLD_RT_DEF int64_t tk_net_unix_connect(int64_t path_id, int64_t timeout_ms) {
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

TK_COLD_RT_DEF int64_t tk_net_tcp_connect(int64_t host_id, int64_t port, int64_t timeout_ms) {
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

TK_COLD_RT_DEF int64_t tk_net_tcp_listen(int64_t host_id, int64_t port, int64_t backlog) {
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

TK_COLD_RT_DEF int64_t tk_net_tcp_accept(int64_t listen_fd, int64_t timeout_ms) {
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

static TK_TLS uint32_t tk_net_hot_flag = 0;
#ifdef TK_MT
static _Atomic int32_t tk_net_active_spinners = 0;
static _Atomic int32_t tk_net_max_spinners = 0;

static inline int32_t tk_net_get_max_spinners(void) {
    int32_t m = atomic_load_explicit(&tk_net_max_spinners, memory_order_relaxed);
    if (__builtin_expect(m > 0, 1)) return m;
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    int32_t cap = (n > 2L) ? (int32_t)((n * 3L) / 4L) : 1;
    if (cap < 1) cap = 1;
    atomic_store_explicit(&tk_net_max_spinners, cap, memory_order_relaxed);
    return cap;
}
#endif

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

TK_COLD_RT_DEF int64_t tk_net_read_buf(int64_t fd, int64_t buf_h, int64_t max_bytes) {
    if (fd < 0 || fd > 2147483647LL || max_bytes <= 0 || max_bytes > (64LL << 20)) return -1;
    TkBuf* b = tk_buf_lookup(buf_h);
    if (!b) return -1;
    if (max_bytes > b->cap - b->len) tk_buf_grow(b, b->len + max_bytes);
    uint8_t* dst = b->ptr + b->len;
#ifdef MSG_DONTWAIT
    ssize_t nb = recv((int)fd, dst, (size_t)max_bytes, MSG_DONTWAIT);
    if (nb >= 0) {
        b->len += (int64_t)nb;
        if (nb > 0) tk_net_hot_flag = 1;
        return (int64_t)nb;
    }
    if ((errno == EAGAIN || errno == EWOULDBLOCK) && tk_net_hot_flag) {
        int can_spin = 1;
#ifdef TK_MT
        int32_t max_sp = tk_net_get_max_spinners();
        if (atomic_load_explicit(&tk_net_active_spinners, memory_order_relaxed) >= max_sp) {
            can_spin = 0;
        } else if (atomic_fetch_add_explicit(&tk_net_active_spinners, 1, memory_order_relaxed) >= max_sp) {
            atomic_fetch_sub_explicit(&tk_net_active_spinners, 1, memory_order_relaxed);
            can_spin = 0;
        }
#endif
        if (can_spin) {
            uint64_t t0 = 0;
            for (int iter = 0; iter < 4096; iter++) {
                if (iter < 24) {
                    for (int _p = 0; _p < 24; _p++) tk_net_cpu_pause();
                } else {
                    for (int _p = 0; _p < 64; _p++) tk_net_cpu_pause();
                    if ((iter & 15) == 15) sched_yield();
                }
                nb = recv((int)fd, dst, (size_t)max_bytes, MSG_DONTWAIT);
                if (nb >= 0) {
#ifdef TK_MT
                    atomic_fetch_sub_explicit(&tk_net_active_spinners, 1, memory_order_relaxed);
#endif
                    b->len += (int64_t)nb;
                    return (int64_t)nb;
                }
                if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
#ifdef TK_MT
                    atomic_fetch_sub_explicit(&tk_net_active_spinners, 1, memory_order_relaxed);
#endif
                    if (errno == ENOTSOCK) break;
                    return -1;
                }
                if (iter == 16) {
                    t0 = tk_net_mono_ns();
                } else if (iter > 16 && (iter & 7) == 7 && (tk_net_mono_ns() - t0) >= 200000ULL) {
                    break;
                }
            }
#ifdef TK_MT
            atomic_fetch_sub_explicit(&tk_net_active_spinners, 1, memory_order_relaxed);
#endif
            tk_net_hot_flag = 0;
        }
    }
#endif
    ssize_t n;
    do { n = read((int)fd, dst, (size_t)max_bytes); } while (n < 0 && errno == EINTR);
    if (n < 0) return -1;
    b->len += (int64_t)n;
    if (n > 0) tk_net_hot_flag = 1;
    return (int64_t)n;
}

TK_COLD_RT_DEF int64_t tk_net_write_buf(int64_t fd, int64_t buf_h, int64_t off, int64_t len) {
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
    if (sent > 0) tk_net_hot_flag = 1;
    return sent;
}

TK_COLD_RT_DEF int64_t tk_net_close(int64_t fd) {
    if (fd > 2 && fd <= 2147483647LL) close((int)fd);
    return 0;
}

TK_COLD_RT_DEF int64_t tk_net_shutdown_write(int64_t fd) {
    if (fd > 2 && fd <= 2147483647LL) (void)shutdown((int)fd, SHUT_WR);
    return 0;
}

TK_COLD_RT_DEF int64_t tk_net_udp_socket(int64_t ipv6) {
    int s = tk_socket_cloexec(ipv6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0);
    return (int64_t)s;
}

#ifdef TK_HAS_RT_DROP
TK_COLD_RT_DEF int64_t tk_net_udp_bind(int64_t host_id, int64_t port) {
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

TK_COLD_RT_DEF int64_t tk_net_udp_send_to(int64_t fd, int64_t host_id, int64_t port, int64_t buf_h, int64_t off, int64_t len) {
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

TK_COLD_RT_DEF int64_t tk_net_udp_recv(int64_t fd, int64_t buf_h, int64_t max_bytes, int64_t timeout_ms) {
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

TK_COLD_RT_DEF int64_t tk_net_poll2(int64_t fd1, int64_t fd2, int64_t timeout_ms) {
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

TK_COLD_RT_DEF int64_t tk_net_peer_ip(int64_t fd) {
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

TK_COLD_RT_DEF int64_t tk_net_socket_fd(int64_t fd) {
    return (fd >= 0 && fd <= 2147483647LL) ? fd : -1;
}

TK_COLD_RT_DEF int64_t tk_net_tcp_port(int64_t fd) {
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

#ifdef TK_HAS_RT_DROP
TK_COLD_RT_DEF int64_t tk_net_tcp_listen_reuseport(int64_t host_id, int64_t port, int64_t backlog) {
    char hbuf[512];
    int64_t hlen = tk_rt_str_copy_to_buf(host_id, (uint8_t*)hbuf, (int64_t)sizeof(hbuf) - 1);
    if (hlen < 0 || hlen >= (int64_t)sizeof(hbuf) || port < 0 || port > 65535) return -1;
    if (hlen > 0 && memchr(hbuf, 0, (size_t)hlen) != NULL) return -1;
    hbuf[hlen] = '\0';
    int bl = backlog <= 0 ? 1024 : (backlog > 65535 ? 65535 : (int)backlog);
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
#ifdef SO_REUSEPORT
        (void)setsockopt(s, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
#endif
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

TK_COLD_RT_DEF int64_t tk_net_set_nonblock(int64_t fd, int64_t nonblock) {
    if (fd < 0 || fd > 2147483647LL) return 0;
    int flags = fcntl((int)fd, F_GETFL, 0);
    if (flags < 0) return 0;
    int nflags = nonblock ? (flags | O_NONBLOCK) : (flags & ~O_NONBLOCK);
    if (nflags == flags) return 1;
    return fcntl((int)fd, F_SETFL, nflags) == 0 ? 1 : 0;
}

TK_COLD_RT_DEF int64_t tk_net_tcp_accept_nb(int64_t listen_fd) {
    if (listen_fd < 0 || listen_fd > 2147483647LL) return -1;
    int c;
#if defined(__linux__) && defined(SOCK_NONBLOCK) && defined(SOCK_CLOEXEC)
    do { c = accept4((int)listen_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC); } while (c < 0 && errno == EINTR);
#else
    do { c = accept((int)listen_fd, NULL, NULL); } while (c < 0 && errno == EINTR);
    if (c >= 0) {
        (void)fcntl(c, F_SETFD, FD_CLOEXEC);
        (void)tk_net_set_nonblock((int64_t)c, 1);
    }
#endif
    if (c < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) return -2;
        return -1;
    }
    int nodelay = 1;
    (void)setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
#ifdef TCP_QUICKACK
    (void)setsockopt(c, IPPROTO_TCP, TCP_QUICKACK, &nodelay, sizeof(nodelay));
#endif
#ifdef SO_NOSIGPIPE
    (void)setsockopt(c, SOL_SOCKET, SO_NOSIGPIPE, &nodelay, sizeof(nodelay));
#endif
    return (int64_t)c;
}

TK_COLD_RT_DEF int64_t tk_net_read_buf_nb(int64_t fd, int64_t buf_h, int64_t max_bytes) {
    if (fd < 0 || fd > 2147483647LL || max_bytes <= 0 || max_bytes > (64LL << 20)) return -1;
    TkBuf* b = tk_buf_lookup(buf_h);
    if (!b) return -1;
    if (max_bytes > b->cap - b->len) tk_buf_grow(b, b->len + max_bytes);
    uint8_t* dst = b->ptr + b->len;
    ssize_t nr;
#ifdef MSG_DONTWAIT
    do { nr = recv((int)fd, dst, (size_t)max_bytes, MSG_DONTWAIT); } while (nr < 0 && errno == EINTR);
    if (nr < 0 && errno == ENOTSOCK) {
        do { nr = read((int)fd, dst, (size_t)max_bytes); } while (nr < 0 && errno == EINTR);
    }
#else
    do { nr = read((int)fd, dst, (size_t)max_bytes); } while (nr < 0 && errno == EINTR);
#endif
    if (nr < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) return -2;
        return -1;
    }
    b->len += (int64_t)nr;
    return (int64_t)nr;
}

TK_COLD_RT_DEF int64_t tk_net_write_buf_nb(int64_t fd, int64_t buf_h, int64_t off, int64_t len) {
    if (fd < 0 || fd > 2147483647LL) return -1;
    TkBuf* b = tk_buf_lookup(buf_h);
    if (!b) return -1;
    if (off < 0 || len <= 0 || off >= b->len) return 0;
    int64_t avail = b->len - off;
    int64_t rem = len < avail ? len : avail;
    if (rem > (1LL << 30)) rem = (1LL << 30);
    ssize_t nw;
#if defined(MSG_NOSIGNAL) && defined(MSG_DONTWAIT)
    do { nw = send((int)fd, b->ptr + off, (size_t)rem, MSG_NOSIGNAL | MSG_DONTWAIT); } while (nw < 0 && errno == EINTR);
    if (nw < 0 && errno == ENOTSOCK) {
        do { nw = write((int)fd, b->ptr + off, (size_t)rem); } while (nw < 0 && errno == EINTR);
    }
#elif defined(MSG_DONTWAIT)
    do { nw = send((int)fd, b->ptr + off, (size_t)rem, MSG_DONTWAIT); } while (nw < 0 && errno == EINTR);
    if (nw < 0 && errno == ENOTSOCK) {
        do { nw = write((int)fd, b->ptr + off, (size_t)rem); } while (nw < 0 && errno == EINTR);
    }
#else
    do { nw = write((int)fd, b->ptr + off, (size_t)rem); } while (nw < 0 && errno == EINTR);
#endif
    if (nw < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) return -2;
        return -1;
    }
    return (int64_t)nw;
}

#if !defined(__linux__) && !(defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__) || defined(__DragonFly__))
typedef struct {
    int fd;
    int64_t token;
    int64_t events;
} TkPosixPollEntry;
#endif

/* Generational lock-free reactor slot table.
 * state layout: bits [63:2] = generation (>= 1), bits [1:0] = status (0=FREE, 1=LIVE, 2=CLOSING, 3=INIT).
 * Handle layout: (gen << 16) | slot_idx (slot_idx in 1..4095, handle > 0).
 */
typedef struct {
#ifdef TK_MT
    _Atomic uint64_t state;
    _Atomic int32_t active_ops;
#else
    uint64_t state;
    int32_t active_ops;
#endif
    int rfd;
#if !defined(__linux__) && !(defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__) || defined(__DragonFly__))
    TkPosixPollEntry* entries;
    int64_t len;
    int64_t cap;
#endif
} TkPollSlot;

#define TK_POLL_SLOTS 4096
static TkPollSlot tk_poll_slots[TK_POLL_SLOTS];

static inline void tk_poll_teardown_owned(TkPollSlot* s, uint64_t next_gen) {
#if defined(__linux__) || defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__) || defined(__DragonFly__)
    if (s->rfd >= 0) {
        close(s->rfd);
        s->rfd = -1;
    }
#else
    if (s->entries) {
        free(s->entries);
        s->entries = NULL;
    }
    s->len = 0;
    s->cap = 0;
    s->rfd = -1;
#endif
#ifdef TK_MT
    atomic_store_explicit(&s->state, (next_gen << 2) | 0ULL, memory_order_release);
#else
    s->state = (next_gen << 2) | 0ULL;
#endif
}

static inline void tk_poll_unpin(TkPollSlot* s) {
#ifdef TK_MT
    int32_t prev = atomic_fetch_sub_explicit(&s->active_ops, 1, memory_order_seq_cst);
    if (prev == 1) {
        uint64_t st = atomic_load_explicit(&s->state, memory_order_seq_cst);
        if ((st & 3ULL) == 2ULL) {
            uint64_t ng = (st >> 2) + 1ULL;
            if (ng == 0 || ng >= (1ULL << 46)) ng = 1ULL;
            uint64_t claim = (ng << 2) | 3ULL;
            if (atomic_compare_exchange_strong_explicit(&s->state, &st, claim, memory_order_acq_rel, memory_order_acquire)) {
                tk_poll_teardown_owned(s, ng);
            }
        }
    }
#else
    s->active_ops--;
    if (s->active_ops == 0 && (s->state & 3ULL) == 2ULL) {
        uint64_t ng = (s->state >> 2) + 1ULL;
        if (ng == 0 || ng >= (1ULL << 46)) ng = 1ULL;
        s->state = (ng << 2) | 3ULL;
        tk_poll_teardown_owned(s, ng);
    }
#endif
}

static inline TkPollSlot* tk_poll_pin(int64_t handle) {
    if (handle <= 0) return NULL;
    uint64_t idx = (uint64_t)handle & 0xFFFFULL;
    uint64_t g = (uint64_t)handle >> 16;
    if (idx == 0 || idx >= TK_POLL_SLOTS || g == 0) return NULL;
    TkPollSlot* s = &tk_poll_slots[idx];
    uint64_t expect = (g << 2) | 1ULL;
#ifdef TK_MT
    if (atomic_load_explicit(&s->state, memory_order_acquire) != expect) return NULL;
    atomic_fetch_add_explicit(&s->active_ops, 1, memory_order_seq_cst);
    if (atomic_load_explicit(&s->state, memory_order_seq_cst) != expect) {
        tk_poll_unpin(s);
        return NULL;
    }
    return s;
#else
    if (s->state != expect) return NULL;
    s->active_ops++;
    return s;
#endif
}

TK_COLD_RT_DEF int64_t tk_net_poll_new(void) {
    int rfd = 0;
#ifdef __linux__
    rfd = epoll_create1(EPOLL_CLOEXEC);
    if (rfd < 0) return -1;
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__) || defined(__DragonFly__)
    rfd = kqueue();
    if (rfd < 0) return -1;
    (void)fcntl(rfd, F_SETFD, FD_CLOEXEC);
#endif
    for (uint64_t i = 1; i < TK_POLL_SLOTS; i++) {
        TkPollSlot* s = &tk_poll_slots[i];
#ifdef TK_MT
        uint64_t st = atomic_load_explicit(&s->state, memory_order_acquire);
        if ((st & 3ULL) != 0ULL) continue;
        if (atomic_load_explicit(&s->active_ops, memory_order_acquire) != 0) continue;
        uint64_t g = (st >> 2);
        if (g == 0 || g >= (1ULL << 46)) g = 1ULL;
        uint64_t init_st = (g << 2) | 3ULL;
        if (!atomic_compare_exchange_strong_explicit(&s->state, &st, init_st, memory_order_acq_rel, memory_order_relaxed)) {
            continue;
        }
        s->rfd = rfd;
        atomic_store_explicit(&s->state, (g << 2) | 1ULL, memory_order_release);
        return (int64_t)((g << 16) | i);
#else
        if ((s->state & 3ULL) != 0ULL) continue;
        uint64_t g = (s->state >> 2);
        if (g == 0 || g >= (1ULL << 46)) g = 1ULL;
        s->rfd = rfd;
        s->state = (g << 2) | 1ULL;
        return (int64_t)((g << 16) | i);
#endif
    }
#if defined(__linux__) || defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__) || defined(__DragonFly__)
    close(rfd);
#endif
    return -1;
}

TK_COLD_RT_DEF int64_t tk_net_poll_add(int64_t poller, int64_t fd, int64_t token, int64_t events) {
    if (fd < 0 || fd > 2147483647LL) return 0;
    TkPollSlot* s = tk_poll_pin(poller);
    if (!s) return 0;
    (void)tk_net_set_nonblock(fd, 1);
    int64_t ok = 0;
#ifdef __linux__
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    uint32_t mask = 0;
    if (events & 1) mask |= EPOLLIN;
    if (events & 2) mask |= EPOLLOUT;
#ifdef EPOLLRDHUP
    mask |= EPOLLRDHUP;
#endif
    ev.events = mask;
    ev.data.u64 = (uint64_t)token;
    if (epoll_ctl(s->rfd, EPOLL_CTL_ADD, (int)fd, &ev) == 0) {
        ok = 1;
    } else if (errno == EEXIST && epoll_ctl(s->rfd, EPOLL_CTL_MOD, (int)fd, &ev) == 0) {
        ok = 1;
    }
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__) || defined(__DragonFly__)
    struct kevent chg[2];
    int nchg = 0;
    EV_SET(&chg[nchg++], (uintptr_t)fd, EVFILT_READ, (events & 1) ? (EV_ADD | EV_ENABLE) : EV_DELETE, 0, 0, (void*)(intptr_t)token);
    EV_SET(&chg[nchg++], (uintptr_t)fd, EVFILT_WRITE, (events & 2) ? (EV_ADD | EV_ENABLE) : EV_DELETE, 0, 0, (void*)(intptr_t)token);
    for (int ci = 0; ci < nchg; ci++) {
        if (kevent(s->rfd, &chg[ci], 1, NULL, 0, NULL) == 0) {
            if ((ci == 0 && (events & 1)) || (ci == 1 && (events & 2))) ok = 1;
        }
    }
    if ((events & 3) == 0) ok = 1;
#else
    for (int64_t i = 0; i < s->len; i++) {
        if (s->entries[i].fd == (int)fd) {
            s->entries[i].token = token;
            s->entries[i].events = events;
            tk_poll_unpin(s);
            return 1;
        }
    }
    if (s->len >= s->cap) {
        int64_t nc = s->cap > 0 ? s->cap * 2 : 32;
        TkPosixPollEntry* ne = (TkPosixPollEntry*)realloc(s->entries, (size_t)nc * sizeof(TkPosixPollEntry));
        if (!ne) { tk_poll_unpin(s); return 0; }
        s->entries = ne;
        s->cap = nc;
    }
    s->entries[s->len].fd = (int)fd;
    s->entries[s->len].token = token;
    s->entries[s->len].events = events;
    s->len++;
    ok = 1;
#endif
    tk_poll_unpin(s);
    return ok;
}

TK_COLD_RT_DEF int64_t tk_net_poll_mod(int64_t poller, int64_t fd, int64_t token, int64_t events) {
    if (fd < 0 || fd > 2147483647LL) return 0;
    TkPollSlot* s = tk_poll_pin(poller);
    if (!s) return 0;
    int64_t ok = 0;
#ifdef __linux__
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    uint32_t mask = 0;
    if (events & 1) mask |= EPOLLIN;
    if (events & 2) mask |= EPOLLOUT;
#ifdef EPOLLRDHUP
    mask |= EPOLLRDHUP;
#endif
    ev.events = mask;
    ev.data.u64 = (uint64_t)token;
    if (epoll_ctl(s->rfd, EPOLL_CTL_MOD, (int)fd, &ev) == 0) ok = 1;
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__) || defined(__DragonFly__)
    struct kevent chg[2];
    EV_SET(&chg[0], (uintptr_t)fd, EVFILT_READ, (events & 1) ? (EV_ADD | EV_ENABLE) : EV_DELETE, 0, 0, (void*)(intptr_t)token);
    EV_SET(&chg[1], (uintptr_t)fd, EVFILT_WRITE, (events & 2) ? (EV_ADD | EV_ENABLE) : EV_DELETE, 0, 0, (void*)(intptr_t)token);
    for (int ci = 0; ci < 2; ci++) {
        if (kevent(s->rfd, &chg[ci], 1, NULL, 0, NULL) == 0) {
            if ((ci == 0 && (events & 1)) || (ci == 1 && (events & 2))) ok = 1;
        }
    }
    if ((events & 3) == 0) ok = 1;
#else
    for (int64_t i = 0; i < s->len; i++) {
        if (s->entries[i].fd == (int)fd) {
            s->entries[i].token = token;
            s->entries[i].events = events;
            ok = 1;
            break;
        }
    }
#endif
    tk_poll_unpin(s);
    return ok;
}

TK_COLD_RT_DEF int64_t tk_net_poll_del(int64_t poller, int64_t fd) {
    if (fd < 0 || fd > 2147483647LL) return 0;
    TkPollSlot* s = tk_poll_pin(poller);
    if (!s) return 0;
    int64_t ok = 0;
#ifdef __linux__
    if (epoll_ctl(s->rfd, EPOLL_CTL_DEL, (int)fd, NULL) == 0) ok = 1;
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__) || defined(__DragonFly__)
    struct kevent chg[2];
    EV_SET(&chg[0], (uintptr_t)fd, EVFILT_READ, EV_DELETE, 0, 0, NULL);
    EV_SET(&chg[1], (uintptr_t)fd, EVFILT_WRITE, EV_DELETE, 0, 0, NULL);
    if (kevent(s->rfd, &chg[0], 1, NULL, 0, NULL) == 0) ok = 1;
    if (kevent(s->rfd, &chg[1], 1, NULL, 0, NULL) == 0) ok = 1;
#else
    for (int64_t i = 0; i < s->len; i++) {
        if (s->entries[i].fd == (int)fd) {
            s->entries[i] = s->entries[s->len - 1];
            s->len--;
            ok = 1;
            break;
        }
    }
#endif
    tk_poll_unpin(s);
    return ok;
}

TK_COLD_RT_DEF int64_t tk_net_poll_wait(int64_t poller, int64_t out_tokens_h, int64_t out_events_h, int64_t max_events, int64_t timeout_ms) {
    TkArr* tok_a = tk_arr_lookup(out_tokens_h);
    TkArr* ev_a = tk_arr_lookup(out_events_h);
    if (tok_a) tok_a->len = 0;
    if (ev_a) ev_a->len = 0;
    if (!tok_a || !ev_a) return -1;
    TkPollSlot* s = tk_poll_pin(poller);
    if (!s) return -1;
    int64_t limit = max_events < 1 ? 1 : (max_events > 4096 ? 4096 : max_events);
    int64_t out_n = 0;
#ifdef __linux__
    struct epoll_event stack_evs[256];
    struct epoll_event* evs = stack_evs;
    if (limit > 256) {
        evs = (struct epoll_event*)malloc((size_t)limit * sizeof(struct epoll_event));
        if (!evs) { tk_poll_unpin(s); return -1; }
    }
    int tms = timeout_ms < 0 ? -1 : (timeout_ms > 2147483647LL ? 2147483647 : (int)timeout_ms);
    int nr = epoll_wait(s->rfd, evs, (int)limit, tms);
    if (nr < 0) {
        int saved_err = errno;
        if (evs != stack_evs) free(evs);
        tk_poll_unpin(s);
        return saved_err == EINTR ? 0 : -1;
    }
    if (nr > 0) {
        if (tok_a->cap < nr) tk_arr_grow(tok_a, (int64_t)nr);
        if (ev_a->cap < nr) tk_arr_grow(ev_a, (int64_t)nr);
        for (int i = 0; i < nr; i++) {
            uint32_t e = evs[i].events;
            int64_t mask = 0;
            if (e & EPOLLIN) mask |= 1;
            if (e & EPOLLOUT) mask |= 2;
#ifdef EPOLLRDHUP
            if (e & (EPOLLERR | EPOLLHUP | EPOLLRDHUP)) mask |= 4;
#else
            if (e & (EPOLLERR | EPOLLHUP)) mask |= 4;
#endif
            tok_a->ptr[i] = (int64_t)evs[i].data.u64;
            ev_a->ptr[i] = mask;
        }
        tok_a->len = (int64_t)nr;
        ev_a->len = (int64_t)nr;
        out_n = (int64_t)nr;
    }
    if (evs != stack_evs) free(evs);
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__) || defined(__DragonFly__)
    struct kevent stack_evs[256];
    struct kevent* evs = stack_evs;
    if (limit > 256) {
        evs = (struct kevent*)malloc((size_t)limit * sizeof(struct kevent));
        if (!evs) { tk_poll_unpin(s); return -1; }
    }
    struct timespec ts;
    struct timespec* tsp = NULL;
    if (timeout_ms >= 0) {
        ts.tv_sec = (time_t)(timeout_ms / 1000);
        ts.tv_nsec = (long)((timeout_ms % 1000) * 1000000LL);
        tsp = &ts;
    }
    int nr = kevent(s->rfd, NULL, 0, evs, (int)limit, tsp);
    if (nr < 0) {
        int saved_err = errno;
        if (evs != stack_evs) free(evs);
        tk_poll_unpin(s);
        return saved_err == EINTR ? 0 : -1;
    }
    if (nr > 0) {
        if (tok_a->cap < nr) tk_arr_grow(tok_a, (int64_t)nr);
        if (ev_a->cap < nr) tk_arr_grow(ev_a, (int64_t)nr);
        for (int i = 0; i < nr; i++) {
            int64_t mask = 0;
            if (evs[i].filter == EVFILT_READ) mask |= 1;
            if (evs[i].filter == EVFILT_WRITE) mask |= 2;
            if (evs[i].flags & (EV_EOF | EV_ERROR)) mask |= 4;
            tok_a->ptr[i] = (int64_t)(intptr_t)evs[i].udata;
            ev_a->ptr[i] = mask;
        }
        tok_a->len = (int64_t)nr;
        ev_a->len = (int64_t)nr;
        out_n = (int64_t)nr;
    }
    if (evs != stack_evs) free(evs);
#else
    if (s->len == 0) {
        if (timeout_ms > 0) {
            struct timespec ts;
            ts.tv_sec = (time_t)(timeout_ms / 1000);
            ts.tv_nsec = (long)((timeout_ms % 1000) * 1000000LL);
            nanosleep(&ts, NULL);
        }
        tk_poll_unpin(s);
        return 0;
    }
    struct pollfd* pfds = (struct pollfd*)malloc((size_t)s->len * sizeof(struct pollfd));
    if (!pfds) { tk_poll_unpin(s); return -1; }
    for (int64_t i = 0; i < s->len; i++) {
        pfds[i].fd = s->entries[i].fd;
        short evm = 0;
        if (s->entries[i].events & 1) evm |= POLLIN;
        if (s->entries[i].events & 2) evm |= POLLOUT;
        pfds[i].events = evm;
        pfds[i].revents = 0;
    }
    int tms = timeout_ms < 0 ? -1 : (timeout_ms > 2147483647LL ? 2147483647 : (int)timeout_ms);
    int nr = poll(pfds, (nfds_t)s->len, tms);
    if (nr < 0) {
        int saved_err = errno;
        free(pfds);
        tk_poll_unpin(s);
        return saved_err == EINTR ? 0 : -1;
    }
    for (int64_t i = 0; i < s->len && out_n < limit; i++) {
        if (pfds[i].revents != 0) {
            int64_t mask = 0;
            if (pfds[i].revents & POLLIN) mask |= 1;
            if (pfds[i].revents & POLLOUT) mask |= 2;
            if (pfds[i].revents & (POLLERR | POLLHUP | POLLNVAL)) mask |= 4;
            tk_arr_push_ptr(tok_a, s->entries[i].token);
            tk_arr_push_ptr(ev_a, mask);
            out_n++;
        }
    }
    free(pfds);
#endif
    tk_poll_unpin(s);
    return out_n;
}

TK_COLD_RT_DEF int64_t tk_net_poll_free(int64_t poller) {
    if (poller <= 0) return 0;
    uint64_t idx = (uint64_t)poller & 0xFFFFULL;
    uint64_t g = (uint64_t)poller >> 16;
    if (idx == 0 || idx >= TK_POLL_SLOTS || g == 0) return 0;
    TkPollSlot* s = &tk_poll_slots[idx];
    uint64_t live = (g << 2) | 1ULL;
    uint64_t closing = (g << 2) | 2ULL;
#ifdef TK_MT
    if (!atomic_compare_exchange_strong_explicit(&s->state, &live, closing, memory_order_seq_cst, memory_order_acquire)) {
        return 0;
    }
    if (atomic_load_explicit(&s->active_ops, memory_order_seq_cst) == 0) {
        uint64_t ng = g + 1ULL;
        if (ng == 0 || ng >= (1ULL << 46)) ng = 1ULL;
        uint64_t claim = (ng << 2) | 3ULL;
        if (atomic_compare_exchange_strong_explicit(&s->state, &closing, claim, memory_order_acq_rel, memory_order_acquire)) {
            tk_poll_teardown_owned(s, ng);
        }
    }
#else
    if (s->state != live) return 0;
    s->state = closing;
    if (s->active_ops == 0) {
        uint64_t ng = g + 1ULL;
        if (ng == 0 || ng >= (1ULL << 46)) ng = 1ULL;
        s->state = (ng << 2) | 3ULL;
        tk_poll_teardown_owned(s, ng);
    }
#endif
    return 1;
}
#endif
