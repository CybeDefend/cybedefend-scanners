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
