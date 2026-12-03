// Annotated test file for c-alloca-variable-size. Deliberately vulnerable: do not run.
#include <alloca.h>
#include <string.h>
#define MAXNAME 64

void copy_name(const char *name, size_t len, int n) {
    // ruleid: c-alloca-variable-size
    char *tmp = alloca(len + 1);
    // ruleid: c-alloca-variable-size
    int *v = alloca(n * sizeof(int));
    // ruleid: c-alloca-variable-size
    char *s = __builtin_alloca(strlen(name) + 1);
    // ok: c-alloca-variable-size
    char *fixed = alloca(128);
    // ok: c-alloca-variable-size
    struct item *it = alloca(sizeof(struct item));
    // ok: c-alloca-variable-size
    char *m = alloca(MAXNAME);
    // ok: c-alloca-variable-size
    int *arr = alloca(16 * sizeof(int));
}

void constant_math(void) {
    // ok: c-alloca-variable-size
    char *b = alloca(4 * 1024);
    // ok: c-alloca-variable-size
    char *c = alloca(PATH_MAX + 1);
    // ok: c-alloca-variable-size
    char *d = alloca(sizeof(struct item) * 8);
}

/* --- adversarial cases --- */
void header_length(const struct pkt *p) {
    // ruleid: c-alloca-variable-size
    char *copy = alloca(p->len + 1);
    // ruleid: c-alloca-variable-size
    char *name = alloca(strlen(p->name) + 1);
    // ok: c-alloca-variable-size
    char *fixed = alloca(64);
    // ok: c-alloca-variable-size
    struct pkt *one = alloca(sizeof(struct pkt));
    // ok: c-alloca-variable-size
    char *page = alloca(PAGE_SIZE * 2);
    use(copy, name, fixed, one, page);
}
