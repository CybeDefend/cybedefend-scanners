// Annotated test file for c-sql-injection. Deliberately vulnerable: do not run.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sqlite3.h>
#include <mysql.h>
#include <libpq-fe.h>
#include <sys/socket.h>
#include <civetweb.h>

void cgi_lookup(sqlite3 *db) {
    char sql[512];
    const char *user = getenv("QUERY_STRING");
    snprintf(sql, sizeof sql, "SELECT * FROM users WHERE name = '%s'", user);
    // ruleid: c-sql-injection
    sqlite3_exec(db, sql, NULL, NULL, NULL);
}

void socket_mysql(MYSQL *conn, int sock) {
    char id[64], q[256];
    int n = recv(sock, id, sizeof id - 1, 0);
    id[n] = 0;
    strcpy(q, "DELETE FROM sessions WHERE token = '");
    strcat(q, id);
    strcat(q, "'");
    // ruleid: c-sql-injection
    mysql_query(conn, q);
}

void civet_pg(struct mg_connection *conn, PGconn *pg) {
    const struct mg_request_info *ri = mg_get_request_info(conn);
    char name[64], q[256];
    mg_get_var(ri->query_string, strlen(ri->query_string), "name", name, sizeof name);
    sprintf(q, "SELECT id FROM items WHERE name = '%s'", name);
    // ruleid: c-sql-injection
    PGresult *r = PQexec(pg, q);
    PQclear(r);
}

void prepare_concat(sqlite3 *db, int sock) {
    char col[32], sql[128];
    sqlite3_stmt *st;
    recv(sock, col, sizeof col, 0);
    snprintf(sql, sizeof sql, "SELECT %s FROM t", col);
    // ruleid: c-sql-injection
    sqlite3_prepare_v2(db, sql, -1, &st, NULL);
}

void mprintf_s(sqlite3 *db) {
    char *q = sqlite3_mprintf("SELECT * FROM t WHERE a = '%s'", getenv("QUERY_STRING"));
    // ruleid: c-sql-injection
    sqlite3_exec(db, q, NULL, NULL, NULL);
}

/* ---- negatives ---- */

void bound(sqlite3 *db) {
    sqlite3_stmt *st;
    // ok: c-sql-injection
    sqlite3_prepare_v2(db, "SELECT * FROM users WHERE name = ?", -1, &st, NULL);
    sqlite3_bind_text(st, 1, getenv("QUERY_STRING"), -1, SQLITE_TRANSIENT);
}

void mprintf_q(sqlite3 *db) {
    char *q = sqlite3_mprintf("SELECT * FROM t WHERE a = %Q", getenv("QUERY_STRING"));
    // ok: c-sql-injection
    sqlite3_exec(db, q, NULL, NULL, NULL);
}

void pq_params(PGconn *pg, int sock) {
    char name[64];
    recv(sock, name, sizeof name, 0);
    const char *vals[1] = {name};
    // ok: c-sql-injection
    PQexecParams(pg, "SELECT id FROM items WHERE name = $1", 1, NULL, vals, NULL, NULL, 0);
}

void pq_escaped(PGconn *pg, int sock) {
    char name[64], q[256];
    recv(sock, name, sizeof name, 0);
    char *lit = PQescapeLiteral(pg, name, strlen(name));
    snprintf(q, sizeof q, "SELECT id FROM items WHERE name = %s", lit);
    // ok: c-sql-injection
    PQexec(pg, q);
}

void mysql_escaped(MYSQL *conn, int sock) {
    char raw[64], esc[130], q[256];
    recv(sock, raw, sizeof raw, 0);
    mysql_real_escape_string(conn, esc, raw, strlen(raw));
    snprintf(q, sizeof q, "SELECT * FROM t WHERE a = '%s'", esc);
    // ok: c-sql-injection
    mysql_query(conn, q);
}

void numeric(sqlite3 *db) {
    char sql[128];
    int id = atoi(getenv("QUERY_STRING"));
    snprintf(sql, sizeof sql, "SELECT * FROM t WHERE id = %d", id);
    // ok: c-sql-injection
    sqlite3_exec(db, sql, NULL, NULL, NULL);
}

void from_config(sqlite3 *db, const char *table) {
    char sql[128];
    snprintf(sql, sizeof sql, "SELECT count(*) FROM %s", table);
    // ok: c-sql-injection
    sqlite3_exec(db, sql, NULL, NULL, NULL);
}


/* --- adversarial cases --- */
void lookup_appended(sqlite3 *db, int sock) {
    char name[64] = "";
    char sql[256];
    size_t used = strlen(name);
    recv(sock, name + used, sizeof(name) - used - 1, 0);
    snprintf(sql, sizeof(sql), "SELECT id FROM users WHERE name = '%s'", name);
    // ruleid: c-sql-injection
    sqlite3_exec(db, sql, NULL, NULL, NULL);
}

void lookup_bound(sqlite3 *db, int sock) {
    char name[64];
    sqlite3_stmt *st;
    int got = recv(sock, name, sizeof(name) - 1, 0);
    if (got <= 0) return;
    name[got] = '\0';
    // ok: c-sql-injection
    sqlite3_prepare_v2(db, "SELECT id FROM users WHERE name = ?1", -1, &st, NULL);
    sqlite3_bind_text(st, 1, name, -1, SQLITE_TRANSIENT);
}

void lookup_numeric(MYSQL *conn, int sock) {
    char raw[32];
    char sql[128];
    int got = recv(sock, raw, sizeof(raw) - 1, 0);
    if (got <= 0) return;
    raw[got] = '\0';
    snprintf(sql, sizeof(sql), "SELECT name FROM users WHERE id = %ld", strtol(raw, NULL, 10));
    // ok: c-sql-injection
    mysql_query(conn, sql);
}

void lookup_escaped(MYSQL *conn, int sock) {
    char raw[64];
    char safe[129];
    char sql[256];
    int got = recv(sock, raw, sizeof(raw) - 1, 0);
    if (got <= 0) return;
    raw[got] = '\0';
    mysql_real_escape_string(conn, safe, raw, strlen(raw));
    snprintf(sql, sizeof(sql), "SELECT id FROM users WHERE name = '%s'", safe);
    // ok: c-sql-injection
    mysql_query(conn, sql);
}

void lookup_strcat(PGconn *conn, int sock) {
    char raw[64];
    char sql[256] = "SELECT id FROM users WHERE name = '";
    int got = recv(sock, raw, sizeof(raw) - 1, 0);
    if (got <= 0) return;
    raw[got] = '\0';
    strcat(sql, raw);
    strcat(sql, "'");
    // ruleid: c-sql-injection
    PQexec(conn, sql);
}

/* --- Flows across functions (Opengrep 2.1.0, --enable-interfile) --- */

static void xf_sink(sqlite3 *db, const char *value) {
    char buf[512];
    snprintf(buf, sizeof buf, "SELECT * FROM users WHERE name = '%s'", value);
    /* Called by the function below with the request value: reported here, on the sink. */
    // ruleid: c-sql-injection
    sqlite3_exec(db, buf, NULL, NULL, NULL);
}

static void xf_sink_fixed_callers(sqlite3 *db, const char *value) {
    char buf[512];
    snprintf(buf, sizeof buf, "SELECT * FROM users WHERE name = '%s'", value);
    /* Every caller passes a fixed string. */
    // ok: c-sql-injection
    sqlite3_exec(db, buf, NULL, NULL, NULL);
}

static const char *xf_same(const char *value) {
    return value;
}

static const char *xf_fixed(const char *value) {
    return "admin";
}

static const char *xf_request_value(void) {
    return getenv("QUERY_STRING");
}

static void xf_build(char *out, size_t size, const char *value) {
    snprintf(out, size, "SELECT * FROM users WHERE name = '%s'", value);
}

void xf_cgi(sqlite3 *db) {
    char buf[512];
    const char *value = getenv("QUERY_STRING");
    xf_sink(db, value);
    xf_sink_fixed_callers(db, "admin");
    /* The helper returns its argument. */
    snprintf(buf, sizeof buf, "SELECT * FROM users WHERE name = '%s'", xf_same(value));
    // ruleid: c-sql-injection
    sqlite3_exec(db, buf, NULL, NULL, NULL);
}

void xf_cgi_fixed(sqlite3 *db) {
    char buf[512];
    const char *value = getenv("QUERY_STRING");
    /* The helper returns a fixed string. */
    snprintf(buf, sizeof buf, "SELECT * FROM users WHERE name = '%s'", xf_fixed(value));
    // ok: c-sql-injection
    sqlite3_exec(db, buf, NULL, NULL, NULL);
}

void xf_cgi_returned(sqlite3 *db) {
    char buf[512];
    /* The request value is read in a helper and returned. */
    snprintf(buf, sizeof buf, "SELECT * FROM users WHERE name = '%s'", xf_request_value());
    // ruleid: c-sql-injection
    sqlite3_exec(db, buf, NULL, NULL, NULL);
}

void xf_cgi_built(sqlite3 *db) {
    char buf[512];
    const char *value = getenv("QUERY_STRING");
    /* The helper writes the request value into the buffer it is given. */
    xf_build(buf, sizeof buf, value);
    // ruleid: c-sql-injection
    sqlite3_exec(db, buf, NULL, NULL, NULL);
}
