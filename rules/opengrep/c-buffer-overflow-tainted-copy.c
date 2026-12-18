// Annotated test file for c-buffer-overflow-tainted-copy. Deliberately vulnerable: do not run.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

int main(int argc, char **argv) {
    char name[32];
    // ruleid: c-buffer-overflow-tainted-copy
    strcpy(name, argv[1]);
    char greeting[64];
    // ruleid: c-buffer-overflow-tainted-copy
    sprintf(greeting, "hello %s", argv[1]);
    // ok: c-buffer-overflow-tainted-copy
    snprintf(greeting, sizeof greeting, "hello %s", argv[1]);
    // ok: c-buffer-overflow-tainted-copy
    sprintf(greeting, "argc=%d", argc);
    // ok: c-buffer-overflow-tainted-copy
    sprintf(greeting, "hello %.20s", argv[1]);
    char *copy = malloc(strlen(argv[2]) + 1);
    /* destination sized from the source */
    // ok: c-buffer-overflow-tainted-copy
    strcpy(copy, argv[2]);
    return 0;
}

void handle(int sock) {
    char pkt[1024];
    char user[64];
    ssize_t n = recv(sock, pkt, sizeof pkt - 1, 0);
    pkt[n] = '\0';
    // ruleid: c-buffer-overflow-tainted-copy
    strcpy(user, pkt);
    char line[128];
    strcpy(line, "user=");
    // ruleid: c-buffer-overflow-tainted-copy
    strcat(line, pkt);
}

void cgi(void) {
    char q[256];
    // ruleid: c-buffer-overflow-tainted-copy
    strcpy(q, getenv("QUERY_STRING"));
}

void checked(int sock) {
    char pkt[1024];
    char user[64];
    recv(sock, pkt, sizeof pkt, 0);
    if (strlen(pkt) >= sizeof user)
        return;
    // ok: c-buffer-overflow-tainted-copy
    strcpy(user, pkt);
}

void checked_len_var(int sock) {
    char pkt[1024];
    char user[64];
    recv(sock, pkt, sizeof pkt, 0);
    size_t len = strlen(pkt);
    if (len >= sizeof user)
        return;
    // ok: c-buffer-overflow-tainted-copy
    strcpy(user, pkt);
}

void from_stdin(void) {
    char in[512], word[16];
    if (fgets(in, sizeof in, stdin) == NULL)
        return;
    in[strcspn(in, "\n")] = 0;
    // ruleid: c-buffer-overflow-tainted-copy
    strcpy(word, in);
}

void bounded_calls(int sock) {
    char pkt[1024], user[64];
    recv(sock, pkt, sizeof pkt, 0);
    // ok: c-buffer-overflow-tainted-copy
    strncpy(user, pkt, sizeof user - 1);
    // ok: c-buffer-overflow-tainted-copy
    snprintf(user, sizeof user, "%s", pkt);
}

void constant_source(void) {
    char buf[16];
    // ok: c-buffer-overflow-tainted-copy
    strcpy(buf, "default");
}

void heap_destination(int sock, struct session *s) {
    char pkt[1024];
    recv(sock, pkt, sizeof pkt, 0);
    s->name = strdup(pkt);
    /* destination is not a fixed array of this function */
    // ok: c-buffer-overflow-tainted-copy
    strcpy(s->name, pkt);
}

/* --- adversarial cases --- */
void appended_then_copied(int sock) {
    char line[512] = "";
    char name[32];
    size_t used = strlen(line);
    recv(sock, line + used, sizeof(line) - used - 1, 0);
    // ruleid: c-buffer-overflow-tainted-copy
    strcpy(name, line);
}

void length_checked_first(int sock) {
    char line[512];
    char name[32];
    int got = recv(sock, line, sizeof(line) - 1, 0);
    if (got <= 0) return;
    line[got] = '\0';
    if (strlen(line) >= sizeof(name)) return;
    // ok: c-buffer-overflow-tainted-copy
    strcpy(name, line);
}

void bounded_copy(int sock) {
    char line[512];
    char name[32];
    int got = recv(sock, line, sizeof(line) - 1, 0);
    if (got <= 0) return;
    line[got] = '\0';
    // ok: c-buffer-overflow-tainted-copy
    snprintf(name, sizeof(name), "%s", line);
    // ok: c-buffer-overflow-tainted-copy
    strncpy(name, line, sizeof(name) - 1);
}

void precision_bounded_format(int sock) {
    char line[512];
    char name[32];
    int got = recv(sock, line, sizeof(line) - 1, 0);
    if (got <= 0) return;
    line[got] = '\0';
    /* %.20s copies at most 20 bytes into a 32-byte buffer */
    // ok: c-buffer-overflow-tainted-copy
    sprintf(name, "%.20s", line);
    // ruleid: c-buffer-overflow-tainted-copy
    sprintf(name, "user=%s", line);
}

/* --- Flows across functions (Opengrep 2.1.0, --enable-interfile) --- */

static void xf_store(const char *value) {
    char copy[32];
    /* Called by xf_handle() with bytes read from the socket: reported here, on the sink. */
    // ruleid: c-buffer-overflow-tainted-copy
    strcpy(copy, value);
}

static void xf_store_into(char *dst, const char *value) {
    /* The size of the destination is not visible here: not reported. */
    // ok: c-buffer-overflow-tainted-copy
    strcpy(dst, value);
}

static void xf_store_fixed_callers(const char *value) {
    char copy[32];
    /* Every caller passes a fixed string. */
    // ok: c-buffer-overflow-tainted-copy
    strcpy(copy, value);
}

static const char *xf_same(const char *value) {
    return value;
}

static const char *xf_fixed(const char *value) {
    return "guest";
}

static void xf_read_line(int sock, char *line, size_t size) {
    int got = recv(sock, line, size - 1, 0);
    line[got > 0 ? got : 0] = '\0';
}

void xf_handle(int sock) {
    char line[512];
    char name[32];
    int got = recv(sock, line, sizeof(line) - 1, 0);
    if (got <= 0) return;
    line[got] = '\0';
    xf_store(line);
    xf_store_into(name, line);
    xf_store_fixed_callers("guest");
    /* The helper returns its argument. */
    // ruleid: c-buffer-overflow-tainted-copy
    strcpy(name, xf_same(line));
    /* The helper returns a fixed string. */
    // ok: c-buffer-overflow-tainted-copy
    strcpy(name, xf_fixed(line));
}

void xf_handle_read_in_helper(int sock) {
    char line[512];
    char name[32];
    /* The helper fills the buffer from the socket. */
    xf_read_line(sock, line, sizeof(line));
    // ruleid: c-buffer-overflow-tainted-copy
    strcpy(name, line);
}

static void xf_parse_arguments(int count, char **args) {
    char name[32];
    if (count < 2) return;
    /* main() hands its argument vector to this function. */
    // ruleid: c-buffer-overflow-tainted-copy
    strcpy(name, args[1]);
    // ok: c-buffer-overflow-tainted-copy
    snprintf(name, sizeof(name), "%s", args[1]);
}

/* A second program (test files are not compiled). */
int main(int argc, char **argv) {
    xf_parse_arguments(argc, argv);
    return 0;
}
