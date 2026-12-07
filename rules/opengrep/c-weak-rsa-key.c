// Annotated test file for c-weak-rsa-key. Deliberately vulnerable: do not run.
#include <openssl/rsa.h>
#include <openssl/evp.h>

void keys(EVP_PKEY_CTX *ctx, RSA *rsa, BIGNUM *e) {
    // ruleid: c-weak-rsa-key
    EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 1024);
    // ruleid: c-weak-rsa-key
    RSA_generate_key_ex(rsa, 512, e, NULL);
    // ruleid: c-weak-rsa-key
    EVP_PKEY *k = EVP_RSA_gen(1024);
    // ok: c-weak-rsa-key
    EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048);
    // ok: c-weak-rsa-key
    RSA_generate_key_ex(rsa, 4096, e, NULL);
    // ok: c-weak-rsa-key
    EVP_PKEY *k2 = EVP_RSA_gen(3072);
}

void more(EVP_PKEY_CTX *ctx, DSA *dsa, mbedtls_rsa_context *rsa, int bits) {
    // ruleid: c-weak-rsa-key
    DSA_generate_parameters_ex(dsa, 1024, NULL, 0, NULL, NULL, NULL);
    // ruleid: c-weak-rsa-key
    mbedtls_rsa_gen_key(rsa, mbedtls_ctr_drbg_random, &drbg, 1024, 65537);
    // ruleid: c-weak-rsa-key
    RSA *old = RSA_generate_key(768, RSA_F4, NULL, NULL);
    /* size chosen at run time: not judged here */
    // ok: c-weak-rsa-key
    EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, bits);
    // ok: c-weak-rsa-key
    mbedtls_rsa_gen_key(rsa, mbedtls_ctr_drbg_random, &drbg, 2048, 65537);
}


/* --- adversarial cases --- */
int make_keys(EVP_PKEY_CTX *ctx, RSA *rsa, BIGNUM *e, int configured_bits) {
    // ruleid: c-weak-rsa-key
    int a = EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 1024);
    // ok: c-weak-rsa-key
    int b = EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 3072);
    // ok: c-weak-rsa-key
    int c = RSA_generate_key_ex(rsa, configured_bits, e, NULL);
    // ok: c-weak-rsa-key
    int d = RSA_generate_key_ex(rsa, 2048, e, NULL);
    return a + b + c + d;
}
