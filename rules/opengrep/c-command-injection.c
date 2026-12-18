// Annotated test file for c-command-injection. Deliberately vulnerable: do not run.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <microhttpd.h>
#include <civetweb.h>
#include <fcgiapp.h>
#include <evhttp.h>
#include <openssl/ssl.h>

/* CGI program: the query string is the request. */
void cgi_ping(void) {
    char cmd[256];
    const char *host = getenv("QUERY_STRING");
    snprintf(cmd, sizeof cmd, "ping -c 1 %s", host);
    // ruleid: c-command-injection
    system(cmd);
}

void cgi_header(void) {
    char cmd[256];
    strcpy(cmd, "echo ");
    strcat(cmd, getenv("HTTP_USER_AGENT"));
    // ruleid: c-command-injection
    FILE *p = popen(cmd, "r");
    pclose(p);
}

void socket_command(int sock) {
    char buf[128];
    char cmd[256];
    ssize_t n = recv(sock, buf, sizeof buf - 1, 0);
    buf[n] = 0;
    sprintf(cmd, "/usr/bin/lookup %s", buf);
    // ruleid: c-command-injection
    system(cmd);
}

void tls_command(SSL *ssl) {
    char line[64];
    SSL_read(ssl, line, sizeof line);
    // ruleid: c-command-injection
    execl("/bin/sh", "sh", "-c", line, (char *)NULL);
}

void tls_program(SSL *ssl) {
    char prog[64];
    SSL_read(ssl, prog, sizeof prog);
    char *args[] = {prog, NULL};
    // ruleid: c-command-injection
    execvp(prog, args);
}

enum MHD_Result answer(void *cls, struct MHD_Connection *conn, const char *url) {
    const char *file = MHD_lookup_connection_value(conn, MHD_GET_ARGUMENT_KIND, "file");
    char cmd[512];
    snprintf(cmd, sizeof cmd, "gzip -c %s", file);
    // ruleid: c-command-injection
    FILE *out = popen(cmd, "r");
    pclose(out);
    return MHD_YES;
}

int civet_handler(struct mg_connection *conn, void *data) {
    const struct mg_request_info *ri = mg_get_request_info(conn);
    char name[64], cmd[128];
    mg_get_var(ri->query_string, strlen(ri->query_string), "name", name, sizeof name);
    snprintf(cmd, sizeof cmd, "id %s", name);
    // ruleid: c-command-injection
    system(cmd);
    // ruleid: c-command-injection
    system(mg_get_request_info(conn)->query_string);
    return 200;
}

void fcgi_loop(FCGX_Request *req) {
    char *q = FCGX_GetParam("QUERY_STRING", req->envp);
    char cmd[300];
    snprintf(cmd, sizeof cmd, "convert %s out.png", q);
    // ruleid: c-command-injection
    system(cmd);
}

void libevent_cb(struct evhttp_request *req, void *arg) {
    const char *uri = evhttp_request_get_uri(req);
    // ruleid: c-command-injection
    system(uri);
}

/* ---- negatives ---- */

void constant_command(void) {
    // ok: c-command-injection
    system("ls -l /var/log");
}

void numeric_only(int sock) {
    char buf[32], cmd[64];
    recv(sock, buf, sizeof buf, 0);
    snprintf(cmd, sizeof cmd, "kill -HUP %d", atoi(buf));
    // ok: c-command-injection
    system(cmd);
}

void numeric_strtol(void) {
    char cmd[64];
    long pid = strtol(getenv("QUERY_STRING"), NULL, 10);
    snprintf(cmd, sizeof cmd, "kill %ld", pid);
    // ok: c-command-injection
    system(cmd);
}

void validated(int sock) {
    char name[64], cmd[128];
    recv(sock, name, sizeof name, 0);
    if (!is_valid_hostname(name))
        return;
    snprintf(cmd, sizeof cmd, "ping -c 1 %s", name);
    // ok: c-command-injection
    system(cmd);
}

void escaped(void) {
    char cmd[512];
    char *q = shell_quote(getenv("QUERY_STRING"));
    snprintf(cmd, sizeof cmd, "grep %s /var/log/app.log", q);
    // ok: c-command-injection
    system(cmd);
}

void argv_array_exec(int sock) {
    char name[64];
    recv(sock, name, sizeof name, 0);
    char *args[] = {"/usr/bin/host", name, NULL};
    /* an argument array is not parsed by a shell */
    // ok: c-command-injection
    execv("/usr/bin/host", args);
}

void non_cgi_env(void) {
    char cmd[256];
    /* the editor the local user chose: not a network input */
    snprintf(cmd, sizeof cmd, "%s /tmp/notes", getenv("EDITOR"));
    // ok: c-command-injection
    system(cmd);
}

void config_value(struct config *cfg) {
    char cmd[256];
    snprintf(cmd, sizeof cmd, "/usr/sbin/sendmail %s", cfg->admin_mail);
    // ok: c-command-injection
    system(cmd);
}

void request_method_compare(void) {
    const char *m = getenv("REQUEST_METHOD");
    // ok: c-command-injection
    if (strcmp(m, "POST") == 0) system("/usr/bin/handle-post");
}

/* --- data appended to a prefix already in the buffer --- */
void appended_command(int sock) {
    char cmd[100] = "ls ";
    size_t used = strlen(cmd);
    int got = recv(sock, (char *)(cmd + used), sizeof(cmd) - used - 1, 0);
    if (got <= 0) return;
    cmd[used + got] = '\0';
    // ruleid: c-command-injection
    system(cmd);
}

void appended_command_shell(int sock) {
    char cmd[100] = "ls ";
    size_t used = strlen(cmd);
    recv(sock, cmd + used, sizeof(cmd) - used - 1, 0);
    // ruleid: c-command-injection
    execl("/bin/sh", "sh", "-c", cmd, NULL);
}

void appended_number_only(int sock) {
    char raw[32] = "";
    char cmd[64];
    recv(sock, raw + strlen(raw), sizeof(raw) - 1, 0);
    snprintf(cmd, sizeof(cmd), "renice %d", atoi(raw));
    // ok: c-command-injection
    system(cmd);
}

void fixed_argv_exec(int sock) {
    char name[64] = "";
    recv(sock, name, sizeof(name) - 1, 0);
    /* request data as one argument of a fixed program: no shell parses it */
    // ok: c-command-injection
    execl("/usr/bin/id", "id", name, NULL);
}

/* --- Flows across functions (Opengrep 2.1.0, --enable-interfile) --- */

static void xf_sink(const char *value) {
    char buf[512];
    snprintf(buf, sizeof buf, "ping -c 1 %s", value);
    /* Called by the function below with the request value: reported here, on the sink. */
    // ruleid: c-command-injection
    system(buf);
}

static void xf_sink_fixed_callers(const char *value) {
    char buf[512];
    snprintf(buf, sizeof buf, "ping -c 1 %s", value);
    /* Every caller passes a fixed string. */
    // ok: c-command-injection
    system(buf);
}

static const char *xf_same(const char *value) {
    return value;
}

static const char *xf_fixed(const char *value) {
    return "localhost";
}

static const char *xf_request_value(void) {
    return getenv("QUERY_STRING");
}

static void xf_build(char *out, size_t size, const char *value) {
    snprintf(out, size, "ping -c 1 %s", value);
}

void xf_cgi(void) {
    char buf[512];
    const char *value = getenv("QUERY_STRING");
    xf_sink(value);
    xf_sink_fixed_callers("localhost");
    /* The helper returns its argument. */
    snprintf(buf, sizeof buf, "ping -c 1 %s", xf_same(value));
    // ruleid: c-command-injection
    system(buf);
}

void xf_cgi_fixed(void) {
    char buf[512];
    const char *value = getenv("QUERY_STRING");
    /* The helper returns a fixed string. */
    snprintf(buf, sizeof buf, "ping -c 1 %s", xf_fixed(value));
    // ok: c-command-injection
    system(buf);
}

void xf_cgi_returned(void) {
    char buf[512];
    /* The request value is read in a helper and returned. */
    snprintf(buf, sizeof buf, "ping -c 1 %s", xf_request_value());
    // ruleid: c-command-injection
    system(buf);
}

void xf_cgi_built(void) {
    char buf[512];
    const char *value = getenv("QUERY_STRING");
    /* The helper writes the request value into the buffer it is given. */
    xf_build(buf, sizeof buf, value);
    // ruleid: c-command-injection
    system(buf);
}

void xf_cgi_checked(void) {
    char buf[512];
    const char *value = getenv("QUERY_STRING");
    /* The value is refused when it holds a shell metacharacter. */
    if (strpbrk(value, ";&|`$<>\"'\\\n")) return;
    snprintf(buf, sizeof buf, "ping -c 1 %s", value);
    // ok: c-command-injection
    system(buf);
}

/* --- other network sources: named socket read(), Apache module, lwan --- */
void named_socket_read(int client_sock, int config_fd) {
    char cmd[256];
    char conf[256];
    read(client_sock, cmd, sizeof cmd - 1);
    // ruleid: c-command-injection
    system(cmd);
    /* A descriptor nothing identifies as a connection. */
    read(config_fd, conf, sizeof conf - 1);
    // ok: c-command-injection
    system(conf);
}

struct queue { int fd; };
struct connection { struct queue q[2]; };

void connection_struct_read(struct connection *cnx, struct queue *cfgq) {
    char cmd[256];
    char conf[256];
    /* The descriptor is a field of a structure named after the connection. */
    read(cnx->q[0].fd, cmd, sizeof cmd - 1);
    // ruleid: c-command-injection
    system(cmd);
    read(cfgq->fd, conf, sizeof conf - 1);
    // ok: c-command-injection
    system(conf);
}

static int apache_handler(request_rec *r) {
    char cmd[512];
    snprintf(cmd, sizeof cmd, "/usr/bin/report %s", r->args);
    // ruleid: c-command-injection
    system(cmd);
    snprintf(cmd, sizeof cmd, "/usr/bin/report %s", apr_table_get(r->headers_in, "X-Report"));
    // ruleid: c-command-injection
    system(cmd);
    char own[512];
    snprintf(own, sizeof own, "/usr/bin/report %s", r->server->server_hostname);
    // ok: c-command-injection
    system(own);
    return 0;
}

void lwan_handler(struct lwan_request *request) {
    char cmd[512];
    snprintf(cmd, sizeof cmd, "/usr/bin/report %s", lwan_request_get_query_param(request, "name"));
    // ruleid: c-command-injection
    system(cmd);
}

void bio_read_command(BIO *bio) {
    char cmd[256];
    BIO_read(bio, cmd, sizeof cmd - 1);
    // ruleid: c-command-injection
    system(cmd);
}
