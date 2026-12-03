// Annotated test file for c-insecure-random. Deliberately vulnerable: do not run.
#include <stdlib.h>
#include <time.h>
#include <openssl/rand.h>

struct session { unsigned long session_id; unsigned char iv[16]; };

void new_session(struct session *s) {
    srand(time(NULL));
    // ruleid: c-insecure-random
    s->session_id = rand();
    for (int i = 0; i < 16; i++)
        // ruleid: c-insecure-random
        s->iv[i] = rand() & 0xff;
}

void generate_token(char *out, size_t n) {
    static const char alphabet[] = "abcdefghijklmnopqrstuvwxyz0123456789";
    for (size_t i = 0; i < n; i++)
        // ruleid: c-insecure-random
        out[i] = alphabet[random() % 36];
}

unsigned int make_password_salt(void) {
    // ruleid: c-insecure-random
    unsigned int salt = rand();
    return salt;
}

void secure(struct session *s, unsigned char *key) {
    // ok: c-insecure-random
    RAND_bytes(key, 32);
    // ok: c-insecure-random
    getrandom(s->iv, sizeof s->iv, 0);
}

void not_secret(int *arr, int n) {
    /* shuffling, jitter, sampling: rand() is fine */
    for (int i = n - 1; i > 0; i--) {
        // ok: c-insecure-random
        int j = rand() % (i + 1);
        int t = arr[i]; arr[i] = arr[j]; arr[j] = t;
    }
    // ok: c-insecure-random
    int backoff_ms = 100 + rand() % 50;
    // ok: c-insecure-random
    int key = rand() % 1000;
    (void)backoff_ms; (void)key;
}

void *dict_get_random_key(struct dict *d) {
    /* a random hash-table key for sampling, not a secret */
    // ok: c-insecure-random
    return entry_at(d, random() % d->size);
}

unsigned long generate_session_key_id(void) {
    // ruleid: c-insecure-random
    return random();
}


/* --- adversarial cases --- */
void fill_token(struct session *s) {
    for (int i = 0; i < 16; i++) {
        // ruleid: c-insecure-random
        s->token[i] = "0123456789abcdef"[rand() % 16];
    }
}

void fill_token_csprng(struct session *s) {
    // ok: c-insecure-random
    RAND_bytes(s->token, sizeof(s->token));
    // ok: c-insecure-random
    arc4random_buf(s->nonce, sizeof(s->nonce));
}

void unrelated_randomness(struct game *g) {
    // ok: c-insecure-random
    g->dice = rand() % 6 + 1;
    // ok: c-insecure-random
    int jitter_ms = rand() % 250;
    // ok: c-insecure-random
    g->shuffle_seed = random();
    sleep_ms(jitter_ms);
}

unsigned make_session_id(void) {
    // ruleid: c-insecure-random
    unsigned session_id = (unsigned)rand() ^ (unsigned)time(NULL);
    return session_id;
}
