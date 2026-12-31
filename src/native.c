/* The C the relay needs that Goose's standard library does not have yet:
   socket calls, libsecp256k1's BIP-340 verification and libpq. Everything
   above these calls (HTTP, WebSocket framing, JSON, Nostr) is Goose. */
#include "goose.h"

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <unistd.h>

#include <libpq-fe.h>
#include <secp256k1.h>
#include <secp256k1_extrakeys.h>
#include <secp256k1_schnorrsig.h>

/* A Goose slice crosses as { data, len }. */
typedef struct { const uint8_t *data; int64_t len; } bytes_t;
typedef struct { uint8_t *data; int64_t len; } mbytes_t;
/* struct PollFd { fd: i32, events: i16, revents: i16 } has struct pollfd's layout. */
typedef struct { struct pollfd *data; int64_t len; } pollfds_t;

static void set_nonblocking(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

int32_t gn_listen(int32_t port) {
    signal(SIGPIPE, SIG_IGN);
    int fd = socket(AF_INET6, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1, zero = 0;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof zero);
    struct sockaddr_in6 a;
    memset(&a, 0, sizeof a);
    a.sin6_family = AF_INET6;
    a.sin6_addr = in6addr_any;
    a.sin6_port = htons((uint16_t)port);
    if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0 || listen(fd, 128) < 0) {
        close(fd);
        return -1;
    }
    set_nonblocking(fd);
    return fd;
}

/* A new connection, or -1 when none is waiting. */
int32_t gn_accept(int32_t lfd) {
    int fd = accept(lfd, NULL, NULL);
    if (fd < 0) return -1;
    set_nonblocking(fd);
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    return fd;
}

int32_t gn_poll(pollfds_t fds, int32_t timeout_ms) {
    int r = poll(fds.data, (nfds_t)fds.len, timeout_ms);
    return r < 0 && errno == EINTR ? 0 : r;
}

/* Bytes read; 0 at end of stream, -1 on error, -2 when nothing is ready. */
int64_t gn_recv(int32_t fd, mbytes_t buf) {
    if (buf.len <= 0) return -2;
    ssize_t n = recv(fd, buf.data, (size_t)buf.len, 0);
    if (n < 0) return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR ? -2 : -1;
    return n;
}

/* Send everything, waiting up to 5 seconds for room each time the socket
   buffer is full. False means the peer is gone or too slow. */
bool gn_send(int32_t fd, bytes_t data) {
    int64_t off = 0;
    while (off < data.len) {
        ssize_t n = send(fd, data.data + off, (size_t)(data.len - off), MSG_NOSIGNAL);
        if (n > 0) { off += n; continue; }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd p = { fd, POLLOUT, 0 };
            if (poll(&p, 1, 5000) <= 0) return false;
            continue;
        }
        return false;
    }
    return true;
}

/* Send what fits without waiting: bytes sent, 0 when the socket buffer is
   full, -1 when the peer is gone. */
int64_t gn_send_some(int32_t fd, bytes_t data) {
    ssize_t n = send(fd, data.data, (size_t)data.len, MSG_NOSIGNAL);
    if (n < 0) return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR ? 0 : -1;
    return n;
}

void gn_close(int32_t fd) { close(fd); }

/* The peer's address as text (an IPv4-mapped address as plain IPv4) into
   buf; returns its length, or 0 when unknown. */
int64_t gn_peer(int32_t fd, mbytes_t buf) {
    struct sockaddr_in6 a;
    socklen_t len = sizeof a;
    char s[INET6_ADDRSTRLEN];
    if (getpeername(fd, (struct sockaddr *)&a, &len) < 0 || a.sin6_family != AF_INET6) return 0;
    if (IN6_IS_ADDR_V4MAPPED(&a.sin6_addr)) {
        if (!inet_ntop(AF_INET, &a.sin6_addr.s6_addr[12], s, sizeof s)) return 0;
    } else if (!inet_ntop(AF_INET6, &a.sin6_addr, s, sizeof s)) {
        return 0;
    }
    int64_t n = (int64_t)strlen(s);
    if (n > buf.len) return 0;
    memcpy(buf.data, s, (size_t)n);
    return n;
}

bool gn_random(mbytes_t buf) {
    int64_t off = 0;
    while (off < buf.len) {
        ssize_t n = getrandom(buf.data + off, (size_t)(buf.len - off), 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        off += n;
    }
    return true;
}

/* ---- BIP-340 ---- */

static secp256k1_context *secp;

bool gn_schnorr_verify(bytes_t sig, bytes_t msg, bytes_t pubkey) {
    if (sig.len != 64 || msg.len != 32 || pubkey.len != 32) return false;
    if (!secp) secp = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    secp256k1_xonly_pubkey pk;
    if (!secp256k1_xonly_pubkey_parse(secp, &pk, pubkey.data)) return false;
    return secp256k1_schnorrsig_verify(secp, sig.data, msg.data, 32, &pk) == 1;
}

/* ---- PostgreSQL ---- */

static PGconn *db;
static char *db_url;

static void ignore_notice(void *arg, const char *msg) { (void)arg; (void)msg; }

static void append_error(gs_rref out, const char *msg) {
    size_t n = strlen(msg);
    while (n > 0 && (msg[n - 1] == '\n' || msg[n - 1] == ' ')) n--;
    gs_bld_append(out, msg, (int64_t)n);
}

bool gn_db_open(bytes_t url, gs_rref err) {
    free(db_url);
    db_url = malloc((size_t)url.len + 1);
    memcpy(db_url, url.data, (size_t)url.len);
    db_url[url.len] = 0;
    db = PQconnectdb(db_url);
    if (PQstatus(db) != CONNECTION_OK) {
        append_error(err, PQerrorMessage(db));
        PQfinish(db);
        db = NULL;
        return false;
    }
    PQsetNoticeProcessor(db, ignore_notice, NULL);
    return true;
}

static uint32_t get_u32(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

/* Run sql with text parameters, packed as (flag byte: 0 null / 1 value,
   u32 LE length, bytes) each. The first column of every row is appended to
   out as (u32 LE length, bytes). Returns the row count for a query, the
   affected count for a command, or -1 with the error message in out. */
int64_t gn_db_exec(bytes_t sql, bytes_t params, gs_rref out) {
    if (!db) { append_error(out, "database is not open"); return -1; }
    if (PQstatus(db) != CONNECTION_OK) PQreset(db);
    int n = 0;
    for (int64_t i = 0; i + 5 <= params.len; i += 5 + get_u32(params.data + i + 1)) n++;
    char **values = calloc((size_t)n + 1, sizeof *values);
    int k = 0;
    for (int64_t i = 0; i + 5 <= params.len; k++) {
        uint32_t len = get_u32(params.data + i + 1);
        if (params.data[i]) {
            values[k] = malloc(len + 1);
            memcpy(values[k], params.data + i + 5, len);
            values[k][len] = 0;
        }
        i += 5 + len;
    }
    char *q = malloc((size_t)sql.len + 1);
    memcpy(q, sql.data, (size_t)sql.len);
    q[sql.len] = 0;
    PGresult *res = PQexecParams(db, q, n, NULL, (const char *const *)values, NULL, NULL, 0);
    free(q);
    for (int i = 0; i < n; i++) free(values[i]);
    free(values);

    int64_t result;
    ExecStatusType st = PQresultStatus(res);
    if (st == PGRES_TUPLES_OK) {
        int rows = PQntuples(res);
        for (int r = 0; r < rows; r++) {
            uint32_t len = (uint32_t)PQgetlength(res, r, 0);
            uint8_t hdr[4] = { len & 0xff, len >> 8 & 0xff, len >> 16 & 0xff, len >> 24 & 0xff };
            gs_bld_append(out, hdr, 4);
            gs_bld_append(out, PQgetvalue(res, r, 0), len);
        }
        result = rows;
    } else if (st == PGRES_COMMAND_OK) {
        result = atoll(PQcmdTuples(res));
    } else {
        append_error(out, res ? PQresultErrorMessage(res) : PQerrorMessage(db));
        result = -1;
    }
    PQclear(res);
    return result;
}
