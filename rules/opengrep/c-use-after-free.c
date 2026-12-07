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

/* --- released under a condition, used under the same condition --- */
/* Not reported: releases in two separate branches. Matching them needs statement-sequence
   patterns that start at every "if"; on files of 20 000+ lines they ran past the per-file
   time limit, so the shape was left out. */
int same_condition_use(struct frame *f, int done) {
    // todoruleid: c-use-after-free
    if (done) {
        free(f->pixels);
    }
    account(f);
    if (done) {
        return f->pixels[0];
    }
    return 0;
}

int same_condition_reassigned(struct frame *f, int done) {
    // ok: c-use-after-free
    if (done) {
        free(f->pixels);
        f->pixels = NULL;
    }
    if (done) {
        return f->pixels ? f->pixels[0] : 0;
    }
    return 0;
}

int same_condition_returns(int *vals, int done) {
    // ok: c-use-after-free
    if (done) {
        free(vals);
        return 0;
    }
    if (done) {
        return vals[0];
    }
    return 1;
}

int allocation_check_before_release(int ready) {
    int *vals = NULL;
    /* not reported yet: the nested exit() before the release is taken for a branch that leaves */
    // todoruleid: c-use-after-free
    if (ready) {
        vals = malloc(100 * sizeof(int));
        if (vals == NULL) { exit(1); }
        vals[0] = 5;
        free(vals);
    }
    if (ready) {
        return vals[0];
    }
    return 0;
}
