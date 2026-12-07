// Annotated test file for c-double-free (C++). Deliberately vulnerable: do not run.
struct Widget { int v; };

void twice(Widget *w) {
    // ruleid: c-double-free
    delete w;
    w->v = 0;
    delete w;
}

void array_twice(int *a) {
    // ruleid: c-double-free
    delete[] a;
    delete[] a;
}

void once(Widget *w) {
    // ok: c-double-free
    delete w;
    w = nullptr;
    delete w;
}

void same_condition_delete(Session *s, bool closing) {
    // todoruleid: c-double-free
    if (closing) {
        delete s->parser;
    }
    s->flush();
    if (closing) {
        delete s->parser;
    }
}

void array_then_null(bool err) {
    char *block = new char[32];
    // ok: c-double-free
    if (err) {
        delete[] block;
        block = nullptr;
    }
    delete[] block;
}
