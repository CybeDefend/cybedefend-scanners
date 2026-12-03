// Annotated test file for c-access-toctou. Deliberately vulnerable: do not run.
#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>

int write_for_user(const char *path, const char *data) {
    if (access(path, W_OK) != 0)
        return -1;
    // ruleid: c-access-toctou
    FILE *f = fopen(path, "w");
    fputs(data, f);
    return fclose(f);
}

int read_for_user(const char *path) {
    if (access(path, R_OK) == 0) {
        // ruleid: c-access-toctou
        int fd = open(path, O_RDONLY);
        return fd;
    }
    return -1;
}

int checked_var(const char *path) {
    int ok = access(path, R_OK | W_OK);
    if (ok != 0) return -1;
    // ruleid: c-access-toctou
    return unlink(path);
}

int exists_only(const char *path) {
    if (access(path, F_OK) != 0)
        return 0;
    /* existence probe, not a permission decision */
    // ok: c-access-toctou
    FILE *f = fopen(path, "r");
    return f != NULL;
}

int direct_open(const char *path) {
    // ok: c-access-toctou
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    return fd;
}

int other_path(const char *a, const char *b) {
    if (access(a, R_OK) != 0)
        return -1;
    // ok: c-access-toctou
    FILE *f = fopen(b, "r");
    return f != NULL;
}

int exec_if_allowed(const char *prog, char *const argv[]) {
    if (access(prog, X_OK) == 0)
        // ruleid: c-access-toctou
        return execv(prog, argv);
    return -1;
}

int rename_checked(const char *from, const char *to) {
    if (access(from, W_OK) < 0) return -1;
    // ruleid: c-access-toctou
    return rename(from, to);
}

int stat_only(const char *path) {
    struct stat st;
    if (access(path, R_OK) != 0) return -1;
    /* only metadata, no open */
    // ok: c-access-toctou
    return stat(path, &st);
}

/* --- adversarial cases --- */
int checked_then_other_file(const char *conf, const char *out) {
    if (access(conf, R_OK) != 0) return -1;
    // ok: c-access-toctou
    FILE *f = fopen(out, "w");
    if (f) fclose(f);
    return 0;
}

int existence_probe_only(const char *conf) {
    /* F_OK asks whether the file exists; no permission decision is taken from it */
    if (access(conf, F_OK) != 0) return 0;
    // ok: c-access-toctou
    FILE *f = fopen(conf, "r");
    if (f) fclose(f);
    return 1;
}

int result_saved_then_used(const char *spool) {
    int allowed = access(spool, W_OK);
    if (allowed != 0) return -1;
    // ruleid: c-access-toctou
    int fd = open(spool, O_WRONLY | O_APPEND);
    return fd;
}

int checked_then_removed(const char *lock) {
    if (access(lock, W_OK) == 0) {
        // ruleid: c-access-toctou
        unlink(lock);
    }
    return 0;
}
