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
