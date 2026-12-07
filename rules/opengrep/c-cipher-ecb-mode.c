// Annotated test file for c-cipher-ecb-mode. Deliberately vulnerable: do not run.
#include <openssl/evp.h>

void enc(EVP_CIPHER_CTX *ctx, const unsigned char *key, const unsigned char *iv) {
    // ruleid: c-cipher-ecb-mode
    EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), NULL, key, NULL);
    // ruleid: c-cipher-ecb-mode
    const EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, "AES-256-ECB", NULL);
    // ok: c-cipher-ecb-mode
    EVP_EncryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, key, iv);
    // ok: c-cipher-ecb-mode
    EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv);
    // ok: c-cipher-ecb-mode
    const EVP_CIPHER *g = EVP_CIPHER_fetch(NULL, "AES-256-GCM", NULL);
}

void more(EVP_CIPHER_CTX *ctx, const unsigned char *key) {
    // ruleid: c-cipher-ecb-mode
    EVP_DecryptInit_ex(ctx, EVP_aes_256_ecb(), NULL, key, NULL);
    // ruleid: c-cipher-ecb-mode
    EVP_CipherInit_ex(ctx, EVP_camellia_128_ecb(), NULL, key, NULL, 1);
    // ruleid: c-cipher-ecb-mode
    const EVP_CIPHER *c2 = EVP_get_cipherbyname("aes-128-ecb");
    // ok: c-cipher-ecb-mode
    EVP_EncryptInit_ex(ctx, EVP_aes_128_ctr(), NULL, key, NULL);
    /* DES is reported by c-insecure-cipher-algorithm */
    // ok: c-cipher-ecb-mode
    EVP_EncryptInit_ex(ctx, EVP_des_ecb(), NULL, key, NULL);
}


/* --- adversarial cases --- */
int choose_mode(EVP_CIPHER_CTX *ctx, const unsigned char *k, const unsigned char *iv, int legacy) {
    // ruleid: c-cipher-ecb-mode
    const EVP_CIPHER *c = legacy ? EVP_aes_128_ecb() : EVP_aes_128_gcm();
    // ok: c-cipher-ecb-mode
    const EVP_CIPHER *g = EVP_aes_256_gcm();
    // ok: c-cipher-ecb-mode
    const EVP_CIPHER *x = EVP_aes_256_xts();
    // ruleid: c-cipher-ecb-mode
    const EVP_CIPHER *f = EVP_CIPHER_fetch(NULL, "AES-256-ECB", NULL);
    // ok: c-cipher-ecb-mode
    const EVP_CIPHER *h = EVP_CIPHER_fetch(NULL, "AES-256-CBC", NULL);
    return EVP_EncryptInit_ex(ctx, c, NULL, k, iv) + (g != x) + (f != h);
}
