// Annotated test file for c-use-after-free. Deliberately vulnerable: do not run.
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

void close_session(struct session *s) {
    // ruleid: c-use-after-free
    free(s);
    s->state = CLOSED;
}

int read_after(struct session *s) {
    // ruleid: c-use-after-free
    free(s);
    return s->id;
}

void check_after(struct session *s) {
    // ruleid: c-use-after-free
    free(s);
    if (s->flags & 1)
        notify();
}

void string_after(char *name) {
    // ruleid: c-use-after-free
    free(name);
    size_t n = strlen(name);
}

void index_after(int *v) {
    // ruleid: c-use-after-free
    free(v);
    v[0] = 1;
}

void field_after(struct buf *b) {
    // ruleid: c-use-after-free
    free(b->data);
    memcpy(b->data, "x", 1);
}

void nulled(struct session *s) {
    // ok: c-use-after-free
    free(s);
    s = NULL;
    if (s) s->state = 0;
}

void reassigned(struct session *s) {
    // ok: c-use-after-free
    free(s);
    s = new_session();
    s->state = OPEN;
}

void early_return(struct session *s, int err) {
    if (err) {
        free(s);
        return;
    }
    // ok: c-use-after-free
    s->state = OPEN;
}

void list_walk(struct node *head) {
    struct node *n = head;
    while (n) {
        struct node *next = n->next;
        // ok: c-use-after-free
        free(n);
        n = next;
    }
}

void pointer_compared(char *p, char *q) {
    // ok: c-use-after-free
    free(p);
    if (p == q) q = NULL;
}

void other_pointer(struct session *s, struct session *t) {
    // ok: c-use-after-free
    free(s);
    t->state = 0;
}

int cleanup_label(struct session *s, int fail) {
    if (fail)
        goto err;
    // ok: c-use-after-free
    free(s);
    return 0;
 err:
    log_id(s->id);
    free(s);
    return -1;
}

void parse_fields(struct sshbuf *b, const char *expect) {
    char *cp = NULL;
    if (get_cstring(b, &cp) != 0)
        fatal("parse user");
    // ok: c-use-after-free
    free(cp);
    if (get_cstring(b, &cp) != 0)
        fatal("parse method");
    if (strcmp(cp, expect) != 0)
        fail();
}
