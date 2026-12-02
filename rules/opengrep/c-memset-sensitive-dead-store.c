// Annotated test file for c-memset-sensitive-dead-store. Deliberately vulnerable: do not run.
#include <stdlib.h>
#include <string.h>

void login(void) {
    char password[64];
    read_password(password, sizeof password);
    check(password);
    // ruleid: c-memset-sensitive-dead-store
    memset(password, 0, sizeof password);
}

int derive(void) {
    unsigned char key[32];
    kdf(key);
    int r = use_key(key);
    // ruleid: c-memset-sensitive-dead-store
    memset(key, 0, sizeof key);
    return r;
}

void drop_token(char *token) {
    // ruleid: c-memset-sensitive-dead-store
    memset(token, 0, strlen(token));
    free(token);
}

void cleansed(void) {
    char password[64];
    read_password(password, sizeof password);
    // ok: c-memset-sensitive-dead-store
    explicit_bzero(password, sizeof password);
}

void reused(void) {
    char key[32];
    // ok: c-memset-sensitive-dead-store
    memset(key, 0, sizeof key);
    fill(key);
    use_key(key);
    explicit_bzero(key, sizeof key);
}

void not_secret(void) {
    char line[256];
    use(line);
    // ok: c-memset-sensitive-dead-store
    memset(line, 0, sizeof line);
}

void caller_owned(struct ctx *c) {
    /* memory owned by the caller stays visible after return: the store is kept */
    // ok: c-memset-sensitive-dead-store
    memset(c->key, 0, sizeof c->key);
}

void public_key_scratch(void) {
    unsigned char ecc_pub_key32[32];
    derive_pub(ecc_pub_key32);
    send_key(ecc_pub_key32);
    // ok: c-memset-sensitive-dead-store
    memset(ecc_pub_key32, 0x00, sizeof(ecc_pub_key32));
}
