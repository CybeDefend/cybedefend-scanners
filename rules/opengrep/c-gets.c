// Annotated test file for c-gets. Deliberately vulnerable: do not run.
#include <stdio.h>
#include <string.h>

void read_name(void) {
    char name[64];
    // ruleid: c-gets
    gets(name);
    // ok: c-gets
    fgets(name, sizeof name, stdin);
    // ok: c-gets
    char *line = NULL; size_t cap = 0; getline(&line, &cap, stdin);
}

struct reader { char *(*gets)(char *); };
void other(struct reader *r, char *buf) {
    /* a member that happens to be called gets */
    // ok: c-gets
    r->gets(buf);
    // ok: c-gets
    fgets_s(buf, 10, stdin);
}

/* --- adversarial cases --- */
void other_readers(char *line, size_t cap, FILE *in) {
    // ok: c-gets
    fgets(line, (int)cap, in);
    // ok: c-gets
    gets_s(line, cap);
    // ok: c-gets
    my_gets(line);
    /* the word gets( in a comment or a string is not a call */
    // ok: c-gets
    puts("never call gets(buf)");
}

char *through_a_condition(char *line) {
    // ruleid: c-gets
    if (gets(line) == NULL) return NULL;
    // ruleid: c-gets
    return gets(line);
}
