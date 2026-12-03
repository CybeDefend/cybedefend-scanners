// Annotated test file for c-insecure-cipher-algorithm. Deliberately vulnerable: do not run.
#include <openssl/evp.h>
#include <openssl/des.h>
#include <openssl/rc4.h>

void encrypt(EVP_CIPHER_CTX *ctx, const unsigned char *key, const unsigned char *iv) {
    // ruleid: c-insecure-cipher-algorithm
    EVP_EncryptInit_ex(ctx, EVP_des_cbc(), NULL, key, iv);
    // ruleid: c-insecure-cipher-algorithm
    EVP_EncryptInit_ex(ctx, EVP_rc4(), NULL, key, NULL);
    // ruleid: c-insecure-cipher-algorithm
    EVP_EncryptInit_ex(ctx, EVP_des_ede3_cbc(), NULL, key, iv);
    // ruleid: c-insecure-cipher-algorithm
    const EVP_CIPHER *bf = EVP_CIPHER_fetch(NULL, "BF-CBC", NULL);
    // ok: c-insecure-cipher-algorithm
    EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv);
    // ok: c-insecure-cipher-algorithm
    EVP_EncryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, key, iv);
    // ok: c-insecure-cipher-algorithm
    const EVP_CIPHER *aes = EVP_CIPHER_fetch(NULL, "AES-256-GCM", NULL);
}

void legacy(const unsigned char *k, unsigned char *buf, size_t n) {
    RC4_KEY rk;
    // ruleid: c-insecure-cipher-algorithm
    RC4_set_key(&rk, 16, k);
    DES_key_schedule ks;
    // ruleid: c-insecure-cipher-algorithm
    DES_set_key_unchecked((const_DES_cblock *)k, &ks);
}


/* --- adversarial cases --- */
int legacy_choices(EVP_CIPHER_CTX *ctx, const unsigned char *k, const unsigned char *iv) {
    // ruleid: c-insecure-cipher-algorithm
    const EVP_CIPHER *a = EVP_des_ede3_cbc();
    // ruleid: c-insecure-cipher-algorithm
    const EVP_CIPHER *b = EVP_get_cipherbyname("rc4");
    // ok: c-insecure-cipher-algorithm
    const EVP_CIPHER *c = EVP_get_cipherbyname("aes-256-gcm");
    // ok: c-insecure-cipher-algorithm
    const EVP_CIPHER *d = EVP_chacha20_poly1305();
    /* a name that only contains the letters "des" */
    // ok: c-insecure-cipher-algorithm
    describe_cipher(ctx);
    return EVP_EncryptInit_ex(ctx, a, NULL, k, iv) + (b != c) + (d != NULL);
}
