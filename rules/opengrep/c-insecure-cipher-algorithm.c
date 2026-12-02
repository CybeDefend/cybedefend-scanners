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
