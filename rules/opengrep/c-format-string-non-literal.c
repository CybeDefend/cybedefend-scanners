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
