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
