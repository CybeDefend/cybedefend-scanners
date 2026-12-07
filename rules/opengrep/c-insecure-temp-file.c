// Annotated test file for c-insecure-temp-file. Deliberately vulnerable: do not run.
#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>

void write_report(const char *data) {
    // ruleid: c-insecure-temp-file
    char *name = tmpnam(NULL);
    FILE *f = fopen(name, "w");
    fputs(data, f);
    fclose(f);
}

void old_style(void) {
    char tmpl[] = "/tmp/app-XXXXXX";
    // ruleid: c-insecure-temp-file
    mktemp(tmpl);
    FILE *f = fopen(tmpl, "w");
    fclose(f);
    // ruleid: c-insecure-temp-file
    char *p = tempnam("/tmp", "app");
    free(p);
}

void atomic(void) {
    char tmpl[] = "/tmp/app-XXXXXX";
    // ok: c-insecure-temp-file
    int fd = mkstemp(tmpl);
    close(fd);
    char dtmpl[] = "/tmp/dir-XXXXXX";
    // ok: c-insecure-temp-file
    mkdtemp(dtmpl);
    // ok: c-insecure-temp-file
    FILE *anon = tmpfile();
    fclose(anon);
}

void exclusive_open(void) {
    char tmpl[] = "/tmp/app-XXXXXX";
    /* the name is only a candidate: O_EXCL refuses an existing file or link */
    // ok: c-insecure-temp-file
    mktemp(tmpl);
    int fd = open(tmpl, O_WRONLY | O_CREAT | O_EXCL, 0600);
    close(fd);
}

void windows_style(void) {
    char name[L_tmpnam];
    // ruleid: c-insecure-temp-file
    tmpnam_r(name);
    // ruleid: c-insecure-temp-file
    char *w = _tempnam("C:\\temp", "app");
    // ok: c-insecure-temp-file
    int fd = mkostemp(name, O_CLOEXEC);
}

void mentions(void) {
    /* the word mktemp in a string is not a call */
    // ok: c-insecure-temp-file
    system("mktemp -d");
}

void wide_name_exclusive(void) {
    wchar_t tmpl[] = L"fnXXXXXX";
    // ok: c-insecure-temp-file
    wchar_t *name = _wmktemp(tmpl);
    if (name == NULL) return;
    int fd = _wopen(name, O_RDWR | O_CREAT | O_EXCL, 0600);
    if (fd != -1) close(fd);
}

void wide_name_not_exclusive(void) {
    wchar_t tmpl[] = L"fnXXXXXX";
    // ruleid: c-insecure-temp-file
    wchar_t *name = _wmktemp(tmpl);
    if (name == NULL) return;
    int fd = _wopen(name, O_RDWR | O_CREAT, 0600);
    if (fd != -1) close(fd);
}
