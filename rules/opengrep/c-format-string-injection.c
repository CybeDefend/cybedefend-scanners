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

/* --- data appended to a buffer that already holds a prefix --- */
void appended_read(int sock) {
    char data[100] = "";
    size_t used = strlen(data);
    int got = recv(sock, (char *)(data + used), sizeof(data) - used - 1, 0);
    if (got <= 0) return;
    data[used + got] = '\0';
    // ruleid: c-format-string-injection
    printf(data);
}

void appended_read_index(int sock) {
    char data[100] = "> ";
    recv(sock, &data[2], sizeof(data) - 3, 0);
    // ruleid: c-format-string-injection
    fprintf(stdout, data);
}

void appended_line(FILE *conf) {
    char line[128] = "";
    size_t used = strlen(line);
    if (fgets(line + used, (int)(sizeof(line) - used), conf) == NULL) return;
    // ruleid: c-format-string-injection
    printf(line);
}

void appended_env(void) {
    char banner[100] = "";
    size_t used = strlen(banner);
    char *extra = getenv("BANNER");
    if (extra != NULL) {
        strncat(banner + used, extra, sizeof(banner) - used - 1);
    }
    // ruleid: c-format-string-injection
    printf(banner);
}

void appended_read_constant_format(int sock) {
    char data[100] = "";
    size_t used = strlen(data);
    recv(sock, data + used, sizeof(data) - used - 1, 0);
    // ok: c-format-string-injection
    printf("%s", data);
    // ok: c-format-string-injection
    printf("%zu bytes\n", used);
}

void library_printf(struct mg_connection *c, int sock) {
    char data[100];
    int got = recv(sock, data, sizeof(data) - 1, 0);
    if (got <= 0) return;
    data[got] = '\0';
    // ruleid: c-format-string-injection
    mg_printf(c, data);
    // ok: c-format-string-injection
    mg_printf(c, "%s", data);
}

/* --- Flows across functions (Opengrep 2.1.0, --enable-interfile) --- */

static void xf_sink(const char *value) {
    char buf[512];
    snprintf(buf, sizeof buf, "%s", value);
    /* Called by the function below with the request value: reported here, on the sink. */
    // ruleid: c-format-string-injection
    printf(buf);
}

static void xf_sink_fixed_callers(const char *value) {
    char buf[512];
    snprintf(buf, sizeof buf, "%s", value);
    /* Every caller passes a fixed string. */
    // ok: c-format-string-injection
    printf(buf);
}

static const char *xf_same(const char *value) {
    return value;
}

static const char *xf_fixed(const char *value) {
    return "hello";
}

static const char *xf_request_value(void) {
    return getenv("QUERY_STRING");
}

static void xf_build(char *out, size_t size, const char *value) {
    snprintf(out, size, "%s", value);
}

void xf_cgi(void) {
    char buf[512];
    const char *value = getenv("QUERY_STRING");
    xf_sink(value);
    xf_sink_fixed_callers("hello");
    /* The helper returns its argument. */
    snprintf(buf, sizeof buf, "%s", xf_same(value));
    // ruleid: c-format-string-injection
    printf(buf);
}

void xf_cgi_fixed(void) {
    char buf[512];
    const char *value = getenv("QUERY_STRING");
    /* The helper returns a fixed string. */
    snprintf(buf, sizeof buf, "%s", xf_fixed(value));
    // ok: c-format-string-injection
    printf(buf);
}

void xf_cgi_returned(void) {
    char buf[512];
    /* The request value is read in a helper and returned. */
    snprintf(buf, sizeof buf, "%s", xf_request_value());
    // ruleid: c-format-string-injection
    printf(buf);
}

void xf_cgi_built(void) {
    char buf[512];
    const char *value = getenv("QUERY_STRING");
    /* The helper writes the request value into the buffer it is given. */
    xf_build(buf, sizeof buf, value);
    // ruleid: c-format-string-injection
    printf(buf);
}

static void xf_usage(int count, char **args) {
    if (count < 2) return;
    /* main() hands its argument vector to this function. */
    // ruleid: c-format-string-injection
    printf(args[1]);
    // ok: c-format-string-injection
    printf("%s\n", args[1]);
}

/* --- printf-style functions of libraries and of the project itself --- */
#include <stdarg.h>
static void log_line(int level, const char *fmt, ...) {
    char line[512];
    va_list ap;
    va_start(ap, fmt);
    /* Reported here when a caller passes input as the format. */
    // ruleid: c-format-string-injection
    project_vformat(line, sizeof line, fmt, ap);
    va_end(ap);
    emit(level, line);
}

static void log_fixed(int level, const char *fmt, ...) {
    char line[512];
    va_list ap;
    va_start(ap, fmt);
    /* Every caller passes a constant format. */
    // ok: c-format-string-injection
    project_vformat(line, sizeof line, fmt, ap);
    va_end(ap);
    emit(level, line);
}

void wrapper_callers(int sock) {
    char buf[256];
    recv(sock, buf, sizeof buf - 1, 0);
    log_line(3, buf);
    log_fixed(3, "peer said: %s", buf);
}

void library_formats(int sock, GError **error, void *zsock) {
    char buf[256];
    recv(sock, buf, sizeof buf - 1, 0);
    // ruleid: c-format-string-injection
    g_warning(buf);
    // ruleid: c-format-string-injection
    g_set_error(error, 1, 2, buf);
    // ruleid: c-format-string-injection
    zsock_connect(zsock, buf);
    // ruleid: c-format-string-injection
    char *copy = g_strdup_printf(buf);
    // ok: c-format-string-injection
    g_set_error(error, 1, 2, "%s", buf);
    // ok: c-format-string-injection
    zsock_connect(zsock, "%s", buf);
    // ok: c-format-string-injection
    char *safe = g_strdup_printf("%s", buf);
    use(copy, safe);
}

void socket_read_named(int client_fd, int cfg_fd) {
    char req[256];
    char cfg[256];
    read(client_fd, req, sizeof req - 1);
    // ruleid: c-format-string-injection
    syslog(LOG_INFO, req);
    use(cfg_fd, cfg);
}

/* A second program (test files are not compiled). */
int main(int argc, char **argv) {
    xf_usage(argc, argv);
    return 0;
}

/* --- hiredis: the command is a printf-style format --- */
void redis_lookup(int sock, redisContext *ctx, redisAsyncContext *ac) {
    char key[128];
    char cmd[256];
    recv(sock, key, sizeof key - 1, 0);
    snprintf(cmd, sizeof cmd, "GET %s", key);
    // ruleid: c-format-string-injection
    redisReply *r = redisCommand(ctx, cmd);
    // ruleid: c-format-string-injection
    redisAsyncCommand(ac, on_reply, NULL, cmd);
    // ok: c-format-string-injection
    redisReply *s = redisCommand(ctx, "GET %s", key);
    // ok: c-format-string-injection
    redisAsyncCommand(ac, on_reply, NULL, "GET %s", key);
    use(r, s);
}

/* --- Apache httpd logging: the format is the fifth argument --- */
static int log_handler(request_rec *r) {
    // ruleid: c-format-string-injection
    ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, r->args);
    // ok: c-format-string-injection
    ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, "bad query: %s", r->args);
    return 0;
}
