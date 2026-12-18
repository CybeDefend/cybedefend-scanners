// Annotated test file for c-path-traversal. Deliberately vulnerable: do not run.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <libgen.h>
#include <limits.h>
#include <sys/socket.h>
#include <microhttpd.h>
#include <mongoose.h>

void cgi_download(void) {
    char path[PATH_MAX];
    const char *name = getenv("QUERY_STRING");
    snprintf(path, sizeof path, "/var/www/files/%s", name);
    // ruleid: c-path-traversal
    FILE *f = fopen(path, "rb");
    fclose(f);
}

void socket_delete(int sock) {
    char name[256], path[512];
    ssize_t n = recv(sock, name, sizeof name - 1, 0);
    name[n] = '\0';
    strcpy(path, "/srv/uploads/");
    strcat(path, name);
    // ruleid: c-path-traversal
    unlink(path);
}

enum MHD_Result serve(void *cls, struct MHD_Connection *conn, const char *url) {
    const char *file = MHD_lookup_connection_value(conn, MHD_GET_ARGUMENT_KIND, "file");
    char full[1024];
    snprintf(full, sizeof full, "%s/%s", "/srv/static", file);
    // ruleid: c-path-traversal
    int fd = open(full, O_RDONLY);
    close(fd);
    return MHD_YES;
}

static void ev_handler(struct mg_connection *c, int ev, void *ev_data) {
    if (ev == MG_EV_HTTP_MSG) {
        struct mg_http_message *hm = (struct mg_http_message *) ev_data;
        char name[128], path[256];
        mg_http_get_var(&hm->query, "name", name, sizeof name);
        snprintf(path, sizeof path, "data/%s", name);
        // ruleid: c-path-traversal
        FILE *out = fopen(path, "w");
        fclose(out);
    }
}

void socket_rename(int sock) {
    char target[256];
    recv(sock, target, sizeof target, 0);
    // ruleid: c-path-traversal
    rename("/tmp/upload.part", target);
}

/* ---- negatives ---- */

void basename_only(void) {
    char path[PATH_MAX];
    char *name = basename(getenv("QUERY_STRING"));
    snprintf(path, sizeof path, "/var/www/files/%s", name);
    // ok: c-path-traversal
    FILE *f = fopen(path, "rb");
    fclose(f);
}

void dotdot_rejected(int sock) {
    char name[256], path[512];
    recv(sock, name, sizeof name, 0);
    if (strstr(name, "..") != NULL)
        return;
    snprintf(path, sizeof path, "/srv/uploads/%s", name);
    // ok: c-path-traversal
    FILE *f = fopen(path, "r");
    fclose(f);
}

void realpath_checked(void) {
    char resolved[PATH_MAX];
    if (realpath(getenv("PATH_INFO"), resolved) == NULL)
        return;
    char *r = realpath(getenv("PATH_INFO"), NULL);
    if (strncmp(r, "/srv/www/", 9) != 0)
        return;
    // ok: c-path-traversal
    FILE *f = fopen(r, "r");
    fclose(f);
}

void validated(int sock) {
    char name[64];
    recv(sock, name, sizeof name, 0);
    if (!is_valid_filename(name))
        return;
    // ok: c-path-traversal
    unlink(name);
}

void numeric_id(void) {
    char path[128];
    long id = strtol(getenv("QUERY_STRING"), NULL, 10);
    snprintf(path, sizeof path, "/srv/reports/%ld.pdf", id);
    // ok: c-path-traversal
    FILE *f = fopen(path, "rb");
    fclose(f);
}

void config_path(const char *conf_dir) {
    char path[512];
    snprintf(path, sizeof path, "%s/app.conf", conf_dir);
    // ok: c-path-traversal
    FILE *f = fopen(path, "r");
    fclose(f);
}

int main(int argc, char **argv) {
    /* a path given on the command line by the user who runs the tool */
    // ok: c-path-traversal
    FILE *f = fopen(argv[1], "r");
    fclose(f);
    return 0;
}

void appended_path(int sock) {
    char path[256] = "/srv/files/";
    size_t used = strlen(path);
    int got = recv(sock, (char *)(path + used), sizeof(path) - used - 1, 0);
    if (got <= 0) return;
    path[used + got] = '\0';
    // ruleid: c-path-traversal
    FILE *f = fopen(path, "rb");
    if (f) fclose(f);
}

void appended_path_checked(int sock) {
    char path[256] = "/srv/files/";
    size_t used = strlen(path);
    int got = recv(sock, path + used, sizeof(path) - used - 1, 0);
    if (got <= 0) return;
    path[used + got] = '\0';
    if (strstr(path, "..") != NULL) return;
    // ok: c-path-traversal
    FILE *f = fopen(path, "rb");
    if (f) fclose(f);
}

/* --- Flows across functions (Opengrep 2.1.0, --enable-interfile) --- */

static void xf_sink(const char *value) {
    char buf[512];
    snprintf(buf, sizeof buf, "/var/www/files/%s", value);
    /* Called by the function below with the request value: reported here, on the sink. */
    // ruleid: c-path-traversal
    fopen(buf, "rb");
}

static void xf_sink_fixed_callers(const char *value) {
    char buf[512];
    snprintf(buf, sizeof buf, "/var/www/files/%s", value);
    /* Every caller passes a fixed string. */
    // ok: c-path-traversal
    fopen(buf, "rb");
}

static const char *xf_same(const char *value) {
    return value;
}

static const char *xf_fixed(const char *value) {
    return "index.html";
}

static const char *xf_request_value(void) {
    return getenv("QUERY_STRING");
}

static void xf_build(char *out, size_t size, const char *value) {
    snprintf(out, size, "/var/www/files/%s", value);
}

void xf_cgi(void) {
    char buf[512];
    const char *value = getenv("QUERY_STRING");
    xf_sink(value);
    xf_sink_fixed_callers("index.html");
    /* The helper returns its argument. */
    snprintf(buf, sizeof buf, "/var/www/files/%s", xf_same(value));
    // ruleid: c-path-traversal
    fopen(buf, "rb");
}

void xf_cgi_fixed(void) {
    char buf[512];
    const char *value = getenv("QUERY_STRING");
    /* The helper returns a fixed string. */
    snprintf(buf, sizeof buf, "/var/www/files/%s", xf_fixed(value));
    // ok: c-path-traversal
    fopen(buf, "rb");
}

void xf_cgi_returned(void) {
    char buf[512];
    /* The request value is read in a helper and returned. */
    snprintf(buf, sizeof buf, "/var/www/files/%s", xf_request_value());
    // ruleid: c-path-traversal
    fopen(buf, "rb");
}

void xf_cgi_built(void) {
    char buf[512];
    const char *value = getenv("QUERY_STRING");
    /* The helper writes the request value into the buffer it is given. */
    xf_build(buf, sizeof buf, value);
    // ruleid: c-path-traversal
    fopen(buf, "rb");
}

/* A pool of buffers: the same structure holds the bytes read from the client
 * in one object and the name of a temporary file in another. */
struct xf_buffer { char *ptr; int is_temp; };

static void xf_pool_release(struct xf_buffer *b) {
    if (b->is_temp) {
        /* Only a buffer that names a temporary file gets here; the engine
         * does not tell the two uses of the structure apart. */
        // todook: c-path-traversal
        unlink(b->ptr);
    }
}

void xf_pool_read(int fd, struct xf_buffer *b) {
    recv(fd, b->ptr, 512, 0);
    b->is_temp = 0;
    xf_pool_release(b);
}

/* --- the path is rewritten in place without its ".." segments --- */
static void remove_double_dots(char *s);
static void log_path(const char *s);

static int upload_normalised(struct mg_connection *c, struct mg_http_message *hm, const char *dir) {
    char name[200] = "", path[256];
    mg_http_get_var(&hm->query, "name", name, sizeof(name));
    snprintf(path, sizeof(path), "%s/%s", dir, name);
    remove_double_dots(path);
    // ok: c-path-traversal
    FILE *fp = fopen(path, "wb");
    if (fp != NULL) fclose(fp);
    return 0;
}

static int upload_only_logged(struct mg_connection *c, struct mg_http_message *hm, const char *dir) {
    char name[200] = "", path[256];
    mg_http_get_var(&hm->query, "name", name, sizeof(name));
    snprintf(path, sizeof(path), "%s/%s", dir, name);
    log_path(path);
    // ruleid: c-path-traversal
    FILE *fp = fopen(path, "wb");
    if (fp != NULL) fclose(fp);
    return 0;
}

/* --- Ulfius: the URL of the request names the file to serve --- */
int callback_static_file(const struct _u_request *request, struct _u_response *response, void *user_data) {
    char path[512];
    snprintf(path, sizeof path, "/srv/www/%s", request->http_url + 8);
    // ruleid: c-path-traversal
    FILE *f = fopen(path, "rb");
    char fixed[512];
    snprintf(fixed, sizeof fixed, "/srv/www/%s", ((struct config *)user_data)->index);
    // ok: c-path-traversal
    FILE *g = fopen(fixed, "rb");
    use(f, g);
    return 0;
}

/* --- realpath() of the path compared with the served folder --- */
int callback_checked_file(const struct _u_request *request, struct _u_response *response, void *user_data) {
    const char *root = ((struct config *)user_data)->files_path;
    char *file_path = msprintf("%s/%s", root, request->http_url + 1);
    char *real_path = realpath(file_path, NULL);
    if (0 == strncmp(root, real_path, strlen(root))) {
        // ok: c-path-traversal
        FILE *f = fopen(file_path, "rb");
        use(f);
    }
    char *other = msprintf("%s/%s", root, request->http_url + 1);
    // ruleid: c-path-traversal
    FILE *g = fopen(other, "rb");
    use(g);
    return 0;
}
