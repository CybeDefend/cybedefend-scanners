// Annotated test file for c-buffer-overflow-tainted-length. Deliberately vulnerable: do not run.
#include <stdint.h>
#include <string.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <openssl/ssl.h>

struct hdr { uint16_t type; uint16_t len; unsigned char data[]; };

void heartbeat(SSL *ssl) {
    unsigned char in[4096], out[4096];
    SSL_read(ssl, in, sizeof in);
    uint16_t payload = (in[1] << 8) | in[2];
    // ruleid: c-buffer-overflow-tainted-length
    memcpy(out, in + 3, payload);
}

void parse(int sock) {
    unsigned char buf[2048];
    char name[64];
    ssize_t n = recv(sock, buf, sizeof buf, 0);
    struct hdr *h = (struct hdr *)buf;
    // ruleid: c-buffer-overflow-tainted-length
    memcpy(name, h->data, ntohs(h->len));
    uint32_t len = ntohl(*(uint32_t *)(buf + 4));
    // ruleid: c-buffer-overflow-tainted-length
    memmove(name, buf + 8, len);
    // ruleid: c-buffer-overflow-tainted-length
    recv(sock, name, len, 0);
}

void parse_checked(int sock) {
    unsigned char buf[2048];
    char name[64];
    ssize_t n = recv(sock, buf, sizeof buf, 0);
    uint16_t len = ntohs(*(uint16_t *)buf);
    if (len > sizeof name || len + 2 > n)
        return;
    // ok: c-buffer-overflow-tainted-length
    memcpy(name, buf + 2, len);
}

void parse_clamped(int sock) {
    unsigned char buf[2048];
    char name[64];
    recv(sock, buf, sizeof buf, 0);
    uint16_t len = ntohs(*(uint16_t *)buf);
    size_t take = MIN(len, sizeof name);
    // ok: c-buffer-overflow-tainted-length
    memcpy(name, buf + 2, take);
}

void received_count(int sock) {
    unsigned char buf[2048], copy[2048];
    ssize_t n = recv(sock, buf, sizeof buf, 0);
    /* the number of bytes actually received, not a value inside the data */
    // ok: c-buffer-overflow-tainted-length
    memcpy(copy, buf, n);
    // ok: c-buffer-overflow-tainted-length
    memcpy(copy, buf, sizeof buf);
    // ok: c-buffer-overflow-tainted-length
    memcpy(copy, buf, strlen((char *)buf));
}

void local_length(const unsigned char *src, size_t len) {
    char dst[64];
    /* the caller's length: not read from the network here */
    // ok: c-buffer-overflow-tainted-length
    memcpy(dst, src, len);
}

void loop_bound(int sock) {
    unsigned char buf[512];
    char out[512];
    recv(sock, buf, sizeof buf, 0);
    int count = buf[0];
    for (int i = 0; i < count && i < (int)sizeof out; i++)
        out[i] = buf[i + 1];
    // ok: c-buffer-overflow-tainted-length
    memcpy(out, buf + 1, count);
}

struct mbuf { unsigned char *pos, *last, *end; };
void read_more(int fd, struct mbuf *b) {
    recv(fd, b->last, b->end - b->last, 0);
    /* free space left in the buffer: a difference of two positions, not a length from the data */
    // ok: c-buffer-overflow-tainted-length
    recv(fd, b->last, b->end - b->last, 0);
}

void sum_checked(int sock, const char *dir) {
    unsigned char buf[1024];
    char path[256];
    recv(sock, buf, sizeof buf, 0);
    uint16_t n = ntohs(*(uint16_t *)buf);
    if (strlen(dir) + (n - 8) + 2 > sizeof path)
        return;
    /* Known limit: a check on a larger expression around the length is not recognised. */
    // todook: c-buffer-overflow-tainted-length
    strncat(path, (char *)buf + 10, n - 8);
}

void offset_checked(int sock, const unsigned char *src, size_t size) {
    unsigned char buf[512], out[256];
    recv(sock, buf, sizeof buf, 0);
    uint32_t off = ntohl(*(uint32_t *)buf);
    uint32_t len = ntohl(*(uint32_t *)(buf + 4));
    if (off + len > sizeof out)
        return;
    /* Known limit: the length is recognised as checked only when it stands alone on one
       side of the comparison (len > size - off, the form that cannot wrap, is recognised). */
    // todook: c-buffer-overflow-tainted-length
    memcpy(out + off, src, len);
}

void offset_checked_nowrap(int sock, const unsigned char *src) {
    unsigned char buf[512], out[256];
    recv(sock, buf, sizeof buf, 0);
    uint32_t off = ntohl(*(uint32_t *)buf);
    uint32_t len = ntohl(*(uint32_t *)(buf + 4));
    if (off > sizeof out || len > sizeof out - off)
        return;
    // ok: c-buffer-overflow-tainted-length
    memcpy(out + off, src, len);
}
