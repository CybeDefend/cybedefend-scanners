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

/* --- adversarial cases --- */
int jail_then_exec(const char *root) {
    // ruleid: c-chroot-without-chdir
    if (chroot(root) != 0) return -1;
    return execl("/bin/server", "server", (char *)NULL);
}

int jail_with_fchdir_before(int dirfd, const char *root) {
    if (fchdir(dirfd) != 0) return -1;
    // ok: c-chroot-without-chdir
    if (chroot(".") != 0) return -1;
    return 0;
}

int jail_then_chdir_checked(const char *root) {
    // ok: c-chroot-without-chdir
    if (chroot(root) == -1) { perror("chroot"); return -1; }
    if (chdir("/") == -1) { perror("chdir"); return -1; }
    return 0;
}
