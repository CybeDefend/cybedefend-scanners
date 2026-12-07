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

/* --- conditional release shapes --- */
/* Not reported: releases in two separate branches. Matching them needs statement-sequence
   patterns that start at every "if"; on files of 20 000+ lines they ran past the per-file
   time limit, so the shape was left out. */
int error_path_falls_through(int err) {
    char *line = malloc(64);
    /* released in a branch that falls through to the common release. Not reported: on real
       code this shape could not be told apart from branches that end in a project-specific
       function that never returns, without making the rule slow on large files. */
    // todoruleid: c-double-free
    if (err) {
        log_msg("bad input");
        free(line);
    }
    finish();
    free(line);
    return 0;
}

int same_condition_twice(struct session *s) {
    // todoruleid: c-double-free
    if (s->closing) {
        free(s->scratch);
    }
    flush(s);
    if (s->closing) {
        free(s->scratch);
    }
    return 0;
}

int conditional_then_return(int err) {
    char *line = malloc(64);
    // ok: c-double-free
    if (err) {
        free(line);
        return -1;
    }
    free(line);
    return 0;
}

int conditional_then_null(int err) {
    char *line = malloc(64);
    // ok: c-double-free
    if (err) {
        free(line);
        line = NULL;
    }
    free(line);
    return 0;
}

int conditional_then_goto(int err) {
    char *line = malloc(64);
    // ok: c-double-free
    if (err) {
        free(line);
        goto out;
    }
    free(line);
out:
    return 0;
}

int opposite_conditions(int owned) {
    char *line = malloc(64);
    // ok: c-double-free
    if (owned) {
        free(line);
    }
    if (!owned) {
        free(line);
    }
    return 0;
}

int reallocated_between(int err) {
    char *line = malloc(64);
    // ok: c-double-free
    if (err) {
        free(line);
    }
    line = malloc(16);
    free(line);
    return 0;
}

int counter_condition(int left) {
    char *chunk;
    /* the condition has a side effect: the two tests are not the same test */
    // ok: c-double-free
    if (left-- > 0) {
        chunk = malloc(8);
        free(chunk);
    }
    if (left-- > 0) {
        chunk = malloc(8);
        free(chunk);
    }
    return 0;
}

int switch_released_twice(int kind) {
    char *line = malloc(64);
    switch (kind) {
    case 1:
        // todoruleid: c-double-free
        free(line);
        break;
    default:
        break;
    }
    /* released in a switch arm, then again: the arm ends with break, which the rule treats as leaving */
    free(line);
    return 0;
}

int release_then_die(int kind) {
    char *value = read_object(kind);
    /* the branch ends in a function that does not return */
    // ok: c-double-free
    if (kind != 3) {
        free(value);
        die("cannot read note data from this kind of object");
    }
    consume(value);
    free(value);
    return 0;
}

int release_then_longjmp(lua_State *L, int failed) {
    char *err = build_error(L);
    /* the wrapper never returns: it unwinds with longjmp */
    // ok: c-double-free
    if (failed) {
        push_error(L, err);
        free(err);
        WILL_LJMP(lua_error(L));
    }
    free(err);
    return 0;
}

int allocation_check_before_release(int ready) {
    int *vals = NULL;
    /* the early exit sits before the release: the branch still falls through after freeing.
       Not reported yet: the engine also sees the nested exit() as "this branch leaves". */
    // todoruleid: c-double-free
    if (ready) {
        vals = malloc(100 * sizeof(int));
        if (vals == NULL) { exit(1); }
        free(vals);
    }
    if (ready) {
        free(vals);
    }
    return 0;
}

int rebuilt_through_address(int argc, char **av) {
    char *command = join_args(argc, av);
    /* released, then filled again through its address inside the same branch */
    // ok: c-double-free
    if (argc == 1) {
        free(command);
        xasprintf(&command, "%s %s", av[0], "default");
    }
    run(command);
    free(command);
    return 0;
}

int reloaded_in_a_condition(const char *path, int have) {
    char *comment = NULL;
    load_public(path, &comment);
    // ok: c-double-free
    if (!have) {
        free(comment);
        if (load_private(path, &comment) != 0)
            log_msg("no private key");
    }
    show(comment);
    free(comment);
    return 0;
}

int project_fatal_helper(struct buf *b, const char *remote) {
    char *name = copy_name(remote);
    int r = buf_put(b, name);
    /* fatal_fr() does not return */
    // ok: c-double-free
    if (r != 0) {
        free(name);
        fatal_fr(r, "buf_put");
    }
    free(name);
    return 0;
}

struct tree_node { struct tree_node *next; };
void unlink_node(struct tree_node *n);
void release_node(struct tree_node *n);

/* "delete" is a plain variable name in C. */
void prune(struct tree_node *root) {
    struct tree_node *cur, *delete;
    // ok: c-double-free
    delete = NULL;
    cur = root;
    while (cur != NULL) {
        if (delete != NULL) {
            unlink_node(delete);
            release_node(delete);
            delete = NULL;
        }
        if (cur->next == NULL)
            delete = cur;
        cur = cur->next;
    }
    if (delete != NULL) {
        unlink_node(delete);
        release_node(delete);
        delete = NULL;
    }
}
