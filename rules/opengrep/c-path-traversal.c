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
