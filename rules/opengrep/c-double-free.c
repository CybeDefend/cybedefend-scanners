// Annotated test file for c-double-free. Deliberately vulnerable: do not run.
#include <stdlib.h>
#include <string.h>

int handle(struct conn *c) {
    char *buf = malloc(c->len);
    if (!buf) return -1;
    // ruleid: c-double-free
    free(buf);
    log_msg("released");
    free(buf);
    return 0;
}

void nested_second(char *p, int err) {
    // ruleid: c-double-free
    free(p);
    if (err) {
        free(p);
    }
}

void error_path_returns(char *p, int err) {
    if (err) {
        free(p);
        return;
    }
    // ok: c-double-free
    free(p);
}

void nulled(char *p) {
    // ok: c-double-free
    free(p);
    p = NULL;
    free(p);
}

void reassigned(char *p, size_t n) {
    // ok: c-double-free
    free(p);
    p = malloc(n);
    use(p);
    free(p);
}

void conditional_realloc(char *p, int again) {
    // ok: c-double-free
    free(p);
    if (again) {
        p = strdup("x");
    }
    free(p);
}

void reinit_by_pointer(struct buf *b) {
    char *data = b->data;
    // ok: c-double-free
    free(data);
    load(b, &data);
    free(data);
}

void different_pointers(char *a, char *b) {
    // ok: c-double-free
    free(a);
    free(b);
}

void struct_member(struct s *x) {
    // ruleid: c-double-free
    free(x->name);
    x->len = 0;
    free(x->name);
}

void switch_cases(char *p, int k) {
    switch (k) {
    case 1:
        free(p);
        break;
    case 2:
        // ok: c-double-free
        free(p);
        break;
    }
}

void loop_body(struct node *head) {
    struct node *n = head;
    while (n) {
        struct node *next = n->next;
        // ok: c-double-free
        free(n);
        n = next;
    }
}

int lookup(const char *path, const char *root) {
    char *tmp = strdup(path);
    if (strncmp(tmp, root, 4) != 0)
        goto err;
    // ok: c-double-free
    free(tmp);
    return match(path);
 err:
    free(tmp);
    return -1;
}

int jump_after_free(char *p, int fail) {
    if (fail)
        goto out;
    /* Known limit: a jump (goto, return, break) between the two calls hides the pair,
       because the second call usually sits on another path (an error label). */
    // todoruleid: c-double-free
    free(p);
    goto out;
 out:
    free(p);
    return 0;
}

void parse_fields(struct sshbuf *b) {
    char *cp = NULL;
    int r;
    if ((r = get_cstring(b, &cp)) != 0)
        fatal("parse user");
    // ok: c-double-free
    free(cp);
    if ((r = get_cstring(b, &cp)) != 0)
        fatal("parse method");
    free(cp);
}

void loop_reload(struct pkt *p, int n) {
    char *oid = NULL;
    do {
        // ok: c-double-free
        free(oid);
        if (get_string(p, &oid) != 0)
            break;
        free(oid);
        oid = NULL;
    } while (--n > 0);
}

void reload_in_condition(const char *a, const char *b2) {
    char *o, *tmp;
    if ((o = tmp = strdup(a)) == NULL || parse(&tmp) != 0)
        abort();
    // ok: c-double-free
    free(o);
    if ((o = tmp = strdup(b2)) == NULL || parse(&tmp) != 0)
        abort();
    free(o);
}
