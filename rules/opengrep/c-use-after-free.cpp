// Annotated test file for c-use-after-free (C++). Deliberately vulnerable: do not run.
struct Conn { int fd; void close(); };

int after_delete(Conn *c) {
    // ruleid: c-use-after-free
    delete c;
    return c->fd;
}

void fine(Conn *c) {
    c->close();
    // ok: c-use-after-free
    delete c;
    c = nullptr;
}

int array_released_then_read(int n) {
    int *vals = new int[n];
    vals[0] = n;
    // ruleid: c-use-after-free
    delete[] vals;
    return vals[0];
}

int array_released_then_replaced(int n) {
    int *vals = new int[n];
    // ok: c-use-after-free
    delete[] vals;
    vals = new int[2];
    vals[0] = 1;
    int r = vals[0];
    delete[] vals;
    return r;
}
