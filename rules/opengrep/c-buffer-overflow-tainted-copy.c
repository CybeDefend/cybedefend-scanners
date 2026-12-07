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
