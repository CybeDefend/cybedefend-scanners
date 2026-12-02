// Annotated test file for c-realloc-same-pointer. Deliberately vulnerable: do not run.
#include <stdlib.h>

void grow(char **pbuf, size_t n, struct vec *v) {
    char *buf = *pbuf;
    // ruleid: c-realloc-same-pointer
    buf = realloc(buf, n * 2);
    // ruleid: c-realloc-same-pointer
    v->items = (int *)realloc(v->items, v->cap * sizeof(int));
    // ok: c-realloc-same-pointer
    char *tmp = realloc(buf, n * 4);
    if (tmp == NULL) return;
    buf = tmp;
    // ok: c-realloc-same-pointer
    v->items = xrealloc(v->items, n);
}

void more(struct buf *b, size_t n, int **arr, size_t m) {
    // ruleid: c-realloc-same-pointer
    b->data = realloc(b->data, n);
    // ruleid: c-realloc-same-pointer
    *arr = reallocarray(*arr, m, sizeof(int));
    /* different pointer on each side: the old one is still held */
    // ok: c-realloc-same-pointer
    b->data = realloc(b->old, n);
    /* reallocf() frees the old block on failure */
    // ok: c-realloc-same-pointer
    b->data = reallocf(b->data, n);
    // ok: c-realloc-same-pointer
    void *grown = realloc(b->data, n);
    if (grown) b->data = grown;
}
