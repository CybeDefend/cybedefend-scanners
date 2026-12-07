// Annotated test file for c-unbounded-string-copy. Deliberately vulnerable: do not run.
#include <stdio.h>
#include <string.h>
#include <stdarg.h>

void build_path(const char *dir, const char *file) {
    char path[256];
    // ruleid: c-unbounded-string-copy
    strcpy(path, dir);
    // ruleid: c-unbounded-string-copy
    strcat(path, file);
    char msg[128];
    // ruleid: c-unbounded-string-copy
    sprintf(msg, "cannot open %s", file);
    // ok: c-unbounded-string-copy
    sprintf(msg, "error %d", 42);
    // ok: c-unbounded-string-copy
    sprintf(msg, "cannot open %.100s", file);
    // ok: c-unbounded-string-copy
    snprintf(msg, sizeof msg, "cannot open %s", file);
    // ok: c-unbounded-string-copy
    strcpy(path, "/etc/app.conf");
    // ok: c-unbounded-string-copy
    strcat(path, "/");
}

void checked(const char *name) {
    char buf[64];
    if (strlen(name) >= sizeof buf)
        return;
    // ok: c-unbounded-string-copy
    strcpy(buf, name);
}

void checked_var(const char *name) {
    char buf[64];
    size_t n = strlen(name);
    if (n >= sizeof buf) return;
    // ok: c-unbounded-string-copy
    strcpy(buf, name);
}

void same_size(void) {
    char a[64], b[64];
    fill(a);
    /* source array of the same declared size */
    // ok: c-unbounded-string-copy
    strcpy(b, a);
}

void pointer_destination(char *out, const char *in) {
    /* size unknown here: not reported by this rule */
    // ok: c-unbounded-string-copy
    strcpy(out, in);
}

void logf(const char *fmt, ...) {
    char line[200];
    va_list ap;
    va_start(ap, fmt);
    // ruleid: c-unbounded-string-copy
    vsprintf(line, fmt, ap);
    va_end(ap);
}

static char global_name[32];
void set_name(const char *n) {
    // ruleid: c-unbounded-string-copy
    strcpy(global_name, n);
}

#define DEV_TTY "/dev/tty"
void tty_name(unsigned n) {
    char name[32];
    /* Known limit: arguments are not paired with their conversions, so the number
       printed with %u is taken as the %s argument. */
    // todook: c-unbounded-string-copy
    sprintf(name, "%s%u", DEV_TTY, n);
    // ok: c-unbounded-string-copy
    sprintf(name, "%s", DEV_TTY);
}

void flag_text(int on) {
    char buf[8];
    // ok: c-unbounded-string-copy
    strcpy(buf, on ? "true" : "false");
}


/* --- adversarial cases --- */
void attribute_copy(void *node) {
    char attr[255];
    // ruleid: c-unbounded-string-copy
    strcpy(attr, (char *)node_attribute(node, "name"));
    use(attr);
}

void number_into_small_buffer(int value) {
    char digits[16];
    /* %d cannot produce more than 11 characters */
    // ok: c-unbounded-string-copy
    sprintf(digits, "%d", value);
    // ok: c-unbounded-string-copy
    strcpy(digits, "none");
}

void size_checked_copy(const char *src) {
    char dst[64];
    if (strlen(src) >= sizeof(dst)) return;
    // ok: c-unbounded-string-copy
    strcpy(dst, src);
}

void same_size_array_copy(void) {
    char a[64];
    char b[64];
    read_line(a, sizeof(a));
    // ok: c-unbounded-string-copy
    strcpy(b, a);
}

void concat_parameter(const char *suffix) {
    char path[128] = "/var/lib/app/";
    // ruleid: c-unbounded-string-copy
    strcat(path, suffix);
    use(path);
}
