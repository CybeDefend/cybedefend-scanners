// Annotated test file for c-setuid-unchecked-return. Deliberately vulnerable: do not run.
#include <stdlib.h>
#include <unistd.h>
#include <grp.h>

void drop(uid_t uid, gid_t gid, const char *user) {
    // ruleid: c-setuid-unchecked-return
    setgroups(0, NULL);
    // ruleid: c-setuid-unchecked-return
    initgroups(user, gid);
    // ruleid: c-setuid-unchecked-return
    setgid(gid);
    // ruleid: c-setuid-unchecked-return
    (void)setuid(uid);
}

void drop_checked(uid_t uid, gid_t gid) {
    // ok: c-setuid-unchecked-return
    if (setgid(gid) != 0)
        abort();
    // ok: c-setuid-unchecked-return
    if (setresuid(uid, uid, uid) == -1)
        abort();
    // ok: c-setuid-unchecked-return
    int rc = seteuid(uid);
    if (rc) abort();
}

void drop_verified(uid_t uid) {
    // ok: c-setuid-unchecked-return
    setuid(uid);
    if (getuid() != uid || geteuid() != uid)
        abort();
}

void drop_flag(gid_t gid) {
    int failed;
    // ok: c-setuid-unchecked-return
    failed = (setgroups(0, NULL) < 0);
    if (failed) abort();
}

int temporarily_use_uid(uid_t euid) {
    /* the caller receives the result */
    // ok: c-setuid-unchecked-return
    return (setreuid(-1, euid));
}
