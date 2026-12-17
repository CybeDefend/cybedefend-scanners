// Annotated test file for c-format-string-non-literal. Deliberately vulnerable: do not run.
#include <stdio.h>
#include <syslog.h>
#include <libintl.h>
#define _(s) gettext(s)
#define USAGE "usage: tool [-v] file\n"

void report(const char *msg, FILE *out, char *line) {
    // ruleid: c-format-string-non-literal
    printf(msg);
    // ruleid: c-format-string-non-literal
    fprintf(out, line);
    // ruleid: c-format-string-non-literal
    syslog(LOG_WARNING, msg);
    char buf[256];
    // ruleid: c-format-string-non-literal
    snprintf(buf, sizeof buf, line);
    // ok: c-format-string-non-literal
    printf("%s", msg);
    // ok: c-format-string-non-literal
    fputs(msg, out);
    // ok: c-format-string-non-literal
    printf("done\n");
    // ok: c-format-string-non-literal
    fprintf(stderr, USAGE);
    // ok: c-format-string-non-literal
    printf(_("No such file\n"));
    // ok: c-format-string-non-literal
    printf(gettext("Saved\n"));
    // ok: c-format-string-non-literal
    fprintf(out, msg ? "yes\n" : "no\n");
}

void wrapper(const char *fmt, int level) {
    /* the wrapper's own format parameter: callers pass literals */
    // ok: c-format-string-non-literal
    printf(fmt);
    // ok: c-format-string-non-literal
    fprintf(stderr, level_format);
    // ok: c-format-string-non-literal
    printf(msg, level);
}

#define ESC "\033"
void terminal(int n) {
    /* a macro pasted to literals is still a literal format */
    // ok: c-format-string-non-literal
    printf(ESC "[H" ESC "[J");
    // ok: c-format-string-non-literal
    printf(ESC"[m");
}

/* --- printf-style functions of libraries --- */
void lib_reply(struct mg_connection *conn, char *json) {
    // ruleid: c-format-string-non-literal
    mg_printf_data(conn, json);
    // ok: c-format-string-non-literal
    mg_printf_data(conn, "%s", json);
}

void lib_bio(BIO *out, const char *line, va_list ap) {
    // ruleid: c-format-string-non-literal
    BIO_printf(out, line);
    /* the v variants take a va_list after the format: a forwarded format, not this rule */
    // ok: c-format-string-non-literal
    BIO_vprintf(out, line, ap);
    // ok: c-format-string-non-literal
    evbuffer_add_vprintf(out, line, ap);
}

void curses_status(WINDOW *win, char *status) {
    // ruleid: c-format-string-non-literal
    wprintw(win, status);
    // ruleid: c-format-string-non-literal
    printw(status);
    // ok: c-format-string-non-literal
    wprintw(win, "%s", status);
}

void own_wrapper(char *msg) {
    // ok: c-format-string-non-literal
    dbg_printf("count=%d", 3);
    // ok: c-format-string-non-literal
    dbg_printf("%s", msg);
    // ok: c-format-string-non-literal
    dbg_printf(LOG_PREFIX_FMT);
}

void error_queue(const char *peer) {
    /* a ternary whose other arm is a literal still passes the variable as the format */
    // ruleid: c-format-string-non-literal
    ERR_raise_data(ERR_LIB_USER, 100, peer != NULL ? peer : "<unknown>");
    // ok: c-format-string-non-literal
    ERR_raise_data(ERR_LIB_USER, 100, "%s", peer != NULL ? peer : "<unknown>");
}

void ternary_formats(int verbose, const char *custom) {
    // ok: c-format-string-non-literal
    printf(verbose ? "done, all checks passed\n" : "done\n");
    // ruleid: c-format-string-non-literal
    fprintf(stderr, custom ? custom : "no message\n");
}

/* --- names that contain "printf" but take no format --- */
JEMALLOC_LIKE_FORMAT_PRINTF(2, 3)
void emit_line(struct emitter *e, const char *format, ...);

void dump_container(const struct container *c, int kind) {
    /* prints a container; its only argument is not a format string */
    // ok: c-format-string-non-literal
    bitset_container_printf(c);
    // ok: c-format-string-non-literal
    stats_printf(kind, 3);
}

/* --- wrappers whose FIRST argument is the format: the second is a value, not a format --- */
char *label_for(const char *pattern_text, int code) {
    // ok: c-format-string-non-literal
    char *a = xasprintf(pattern_text, code);
    // ok: c-format-string-non-literal
    char *b = my_maprintf("%" PRId64, (int64_t)code);
    return a ? a : b;
}

/* --- GLib structured logging: the value after the "MESSAGE" key is a format --- */
void structured_log(const char *message, int tid) {
    // ruleid: c-format-string-non-literal
    g_log_structured("app", G_LOG_LEVEL_WARNING, "MESSAGE", message, "THREAD_ID", "%d", tid);
    // ok: c-format-string-non-literal
    g_log_structured("app", G_LOG_LEVEL_WARNING, "MESSAGE", "%s", message, "THREAD_ID", "%d", tid);
    // ok: c-format-string-non-literal
    g_log_structured("app", G_LOG_LEVEL_WARNING, "CODE_FUNC", message, "MESSAGE", "started");
}

/* --- printf-style functions of libraries: GLib, czmq, Lua, Python C API, curl --- */
void library_printf_styles(const char *message, GError **error, lua_State *L, void *zsock) {
    // ruleid: c-format-string-non-literal
    g_warning(message);
    // ruleid: c-format-string-non-literal
    g_set_error(error, 1, 2, message);
    // ruleid: c-format-string-non-literal
    luaL_error(L, message);
    // ruleid: c-format-string-non-literal
    zsock_connect(zsock, message);
    // ruleid: c-format-string-non-literal
    PyErr_Format(PyExc_ValueError, message);
    // ruleid: c-format-string-non-literal
    curl_msnprintf(buf, sizeof buf, message);
    // ok: c-format-string-non-literal
    g_warning("%s", message);
    // ok: c-format-string-non-literal
    g_set_error(error, 1, 2, "%s", message);
    // ok: c-format-string-non-literal
    luaL_error(L, "bad argument: %s", message);
    // ok: c-format-string-non-literal
    zsock_connect(zsock, "tcp://127.0.0.1:%d", 5555);
}

/* --- hiredis: the command is a printf-style format --- */
void redis_commands(redisContext *ctx, redisAsyncContext *ac, const char *command) {
    // ruleid: c-format-string-non-literal
    redisCommand(ctx, command);
    // ruleid: c-format-string-non-literal
    redisAsyncCommand(ac, on_reply, NULL, command);
    // ok: c-format-string-non-literal
    redisCommand(ctx, "GET %s", command);
}

/* --- Apache httpd logging, GLib error prefixes, Tcl --- */
void module_logging(request_rec *r, server_rec *s, GError **err, Tcl_Obj *obj, const char *msg) {
    // ruleid: c-format-string-non-literal
    ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, msg);
    // ruleid: c-format-string-non-literal
    ap_log_error(APLOG_MARK, APLOG_WARNING, 0, s, msg);
    // ruleid: c-format-string-non-literal
    g_prefix_error(err, msg);
    // ruleid: c-format-string-non-literal
    Tcl_AppendPrintfToObj(obj, msg);
    // ok: c-format-string-non-literal
    ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, "%s", msg);
    // ok: c-format-string-non-literal
    g_prefix_error(err, "%s: ", msg);
    /* Not glibc error(): a project function with the same name and arity. */
    // ok: c-format-string-non-literal
    error(r, 500, msg);
}
