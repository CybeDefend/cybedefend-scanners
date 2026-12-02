// Annotated test file for c-format-string-injection. Deliberately vulnerable: do not run.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <err.h>
#include <sys/socket.h>

int main(int argc, char *argv[]) {
    // ruleid: c-format-string-injection
    printf(argv[1]);
    // ok: c-format-string-injection
    printf("%s\n", argv[1]);
    // ruleid: c-format-string-injection
    fprintf(stderr, argv[2]);
    char msg[256];
    snprintf(msg, sizeof msg, "%s", argv[1]);
    /* msg now holds the argument text */
    // ruleid: c-format-string-injection
    syslog(LOG_ERR, msg);
    // ok: c-format-string-injection
    syslog(LOG_ERR, "%s", msg);
    return 0;
}

void log_peer(int sock) {
    char buf[512];
    int n = recv(sock, buf, sizeof buf - 1, 0);
    buf[n] = '\0';
    // ruleid: c-format-string-injection
    syslog(LOG_INFO, buf);
    char out[600];
    // ruleid: c-format-string-injection
    snprintf(out, sizeof out, buf);
    // ok: c-format-string-injection
    snprintf(out, sizeof out, "peer said: %s", buf);
}

void cgi_error(void) {
    const char *q = getenv("QUERY_STRING");
    // ruleid: c-format-string-injection
    printf(q);
    // ruleid: c-format-string-injection
    errx(1, q);
}

void env_banner(void) {
    char *banner = getenv("APP_BANNER");
    // ruleid: c-format-string-injection
    printf(banner);
}

void file_line(FILE *fp) {
    char line[256];
    while (fgets(line, sizeof line, fp) != NULL) {
        line[strcspn(line, "\n")] = 0;
        // ruleid: c-format-string-injection
        fprintf(stdout, line);
        // ok: c-format-string-injection
        fputs(line, stdout);
    }
}

void fixed_formats(const char *name, int count) {
    static const char *fmt_table[] = {"%d items\n", "%d item\n"};
    // ok: c-format-string-injection
    printf("hello %s\n", name);
    // ok: c-format-string-injection
    printf(fmt_table[count == 1], count);
    // ok: c-format-string-injection
    fprintf(stderr, count > 1 ? "%d errors\n" : "%d error\n", count);
}

void numeric_from_input(int sock) {
    char buf[32];
    recv(sock, buf, sizeof buf, 0);
    int level = atoi(buf);
    // ok: c-format-string-injection
    printf("level %d\n", level);
}

#include <inttypes.h>
void print_atom(FILE *in) {
    unsigned char hdr[8];
    fread(hdr, 1, 8, in);
    uint64_t size = hdr[0];
    /* literals pasted around a format macro: still a constant format */
    // ok: c-format-string-injection
    printf("%c%c%c%c %10" PRIu64 "\n", hdr[4], hdr[5], hdr[6], hdr[7], size);
}
