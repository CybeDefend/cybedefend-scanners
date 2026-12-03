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

/* --- adversarial cases --- */
void drop_in_branch(uid_t run_as) {
    if (getuid() != geteuid()) {
        fprintf(stderr, "dropping privileges\n");
        // ruleid: c-setuid-unchecked-return
        setuid(getuid());
    }
}

int drop_checked_inline(uid_t run_as, gid_t grp) {
    // ok: c-setuid-unchecked-return
    if (setgid(grp) != 0 || setuid(run_as) != 0) return -1;
    // ok: c-setuid-unchecked-return
    int rc = setgroups(0, NULL);
    // ok: c-setuid-unchecked-return
    return rc ? rc : seteuid(run_as);
}

void drop_asserted(uid_t run_as) {
    /* assert() is compiled out with NDEBUG: in a release build nothing checks the call (it may not even run) */
    // ruleid: c-setuid-unchecked-return
    assert(setuid(run_as) == 0);
    // ok: c-setuid-unchecked-return
    if (setresuid(run_as, run_as, run_as) < 0) abort();
}
