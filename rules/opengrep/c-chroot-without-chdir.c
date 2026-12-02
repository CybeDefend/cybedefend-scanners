// Annotated test file for c-chroot-without-chdir. Deliberately vulnerable: do not run.
#include <stdlib.h>
#include <unistd.h>

void jail(const char *dir) {
    // ruleid: c-chroot-without-chdir
    if (chroot(dir) != 0)
        exit(1);
    setuid(65534);
}

void jail2(const char *dir) {
    // ruleid: c-chroot-without-chdir
    chroot(dir);
    drop_privileges();
}

void jail_ok(const char *dir) {
    // ok: c-chroot-without-chdir
    if (chroot(dir) != 0)
        exit(1);
    if (chdir("/") != 0)
        exit(1);
}

void jail_ok2(const char *dir) {
    // ok: c-chroot-without-chdir
    chroot(dir);
    chdir("/");
}

void jail_ok3(const char *dir) {
    if (chdir(dir) != 0)
        exit(1);
    // ok: c-chroot-without-chdir
    if (chroot(".") != 0)
        exit(1);
}

void jail_fd(int root_fd) {
    // ok: c-chroot-without-chdir
    if (fchdir(root_fd) != 0 || chroot(".") != 0)
        exit(1);
}

void jail_wrapper(const char *dir) {
    // ok: c-chroot-without-chdir
    if (chroot(dir))
        die("chroot");
    xchdir("/");
}
