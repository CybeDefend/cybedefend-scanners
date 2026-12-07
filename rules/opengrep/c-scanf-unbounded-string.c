// Annotated test file for c-scanf-unbounded-string. Deliberately vulnerable: do not run.
#include <stdio.h>

void parse(FILE *fp, const char *line) {
    char user[32], host[64], tag[16];
    int port;
    // ruleid: c-scanf-unbounded-string
    scanf("%s", user);
    // ruleid: c-scanf-unbounded-string
    fscanf(fp, "%d %s", &port, host);
    // ruleid: c-scanf-unbounded-string
    sscanf(line, "user=%[^&]&port=%d", user, &port);
    // ruleid: c-scanf-unbounded-string
    sscanf(line, "%%%s", tag);
    // ok: c-scanf-unbounded-string
    scanf("%31s", user);
    // ok: c-scanf-unbounded-string
    fscanf(fp, "%d %63s", &port, host);
    // ok: c-scanf-unbounded-string
    sscanf(line, "user=%31[^&]&port=%d", user, &port);
    // ok: c-scanf-unbounded-string
    sscanf(line, "%d %d", &port, &port);
    // ok: c-scanf-unbounded-string
    sscanf(line, "%*s %15s", tag);
    char *dyn;
    // ok: c-scanf-unbounded-string
    sscanf(line, "%ms", &dyn);
    // ok: c-scanf-unbounded-string
    sscanf(line, "100%%s");
}

/* --- adversarial cases --- */
void field_widths(FILE *in, const char *text) {
    char word[32];
    char rest[64];
    int n;
    // ok: c-scanf-unbounded-string
    fscanf(in, "%31s", word);
    // ok: c-scanf-unbounded-string
    sscanf(text, "%d %63[^\n]", &n, rest);
    // ruleid: c-scanf-unbounded-string
    sscanf(text, "%d %s", &n, word);
    // ruleid: c-scanf-unbounded-string
    fscanf(in, "%[^,],%d", word, &n);
    /* %*s reads and discards: nothing is stored */
    // ok: c-scanf-unbounded-string
    sscanf(text, "%*s %d", &n);
    // ok: c-scanf-unbounded-string
    sscanf(text, "100%% %d", &n);
    /* m allocates the buffer (POSIX) */
    // ok: c-scanf-unbounded-string
    sscanf(text, "%ms", &g_word);
}
