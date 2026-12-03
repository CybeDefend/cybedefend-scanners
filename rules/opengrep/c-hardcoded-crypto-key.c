// Annotated test file for c-hardcoded-crypto-key. Deliberately vulnerable: do not run.
#include <string.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

static const unsigned char master_key[32] = {
    0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81,
    0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4};

void enc_static(EVP_CIPHER_CTX *ctx, const unsigned char *iv) {
    // ruleid: c-hardcoded-crypto-key
    EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, master_key, iv);
}

void enc_literal(EVP_CIPHER_CTX *ctx, const unsigned char *iv) {
    // ruleid: c-hardcoded-crypto-key
    EVP_DecryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, (const unsigned char *)"0123456789abcdef", iv);
}

void mac(const unsigned char *data, size_t n, unsigned char *out) {
    unsigned int len;
    // ruleid: c-hardcoded-crypto-key
    HMAC(EVP_sha256(), "s3cr3t-signing-key", 18, data, n, out, &len);
}

void local_array(EVP_CIPHER_CTX *ctx, const unsigned char *iv) {
    unsigned char key[16] = "fixed-key-123456";
    // ruleid: c-hardcoded-crypto-key
    EVP_EncryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, key, iv);
}

void from_param(EVP_CIPHER_CTX *ctx, const unsigned char *key, const unsigned char *iv) {
    // ok: c-hardcoded-crypto-key
    EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv);
}

void random_key(EVP_CIPHER_CTX *ctx, const unsigned char *iv) {
    unsigned char key[32] = {0};
    RAND_bytes(key, sizeof key);
    // ok: c-hardcoded-crypto-key
    EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv);
}

void derived_key(EVP_CIPHER_CTX *ctx, const char *pass, const unsigned char *salt, const unsigned char *iv) {
    unsigned char key[32] = "placeholder-overwritten-below!!";
    PKCS5_PBKDF2_HMAC(pass, strlen(pass), salt, 16, 600000, EVP_sha256(), 32, key);
    // ok: c-hardcoded-crypto-key
    EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv);
}

void cipher_only(EVP_CIPHER_CTX *ctx) {
    /* key set in a later call */
    // ok: c-hardcoded-crypto-key
    EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL);
}


/* --- adversarial cases --- */
int seal_with_literal(EVP_CIPHER_CTX *ctx, const unsigned char *iv) {
    // ruleid: c-hardcoded-crypto-key
    return EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, (const unsigned char *)"0123456789abcdef0123456789abcdef", iv);
}

int seal_with_loaded_key(EVP_CIPHER_CTX *ctx, const unsigned char *iv, FILE *keyfile) {
    unsigned char key[32] = {0};
    if (fread(key, 1, sizeof(key), keyfile) != sizeof(key)) return 0;
    // ok: c-hardcoded-crypto-key
    return EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv);
}

int seal_with_parameter(EVP_CIPHER_CTX *ctx, const unsigned char *key, const unsigned char *iv) {
    // ok: c-hardcoded-crypto-key
    return EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv);
}

int two_step_init(EVP_CIPHER_CTX *ctx, const unsigned char *iv) {
    /* cipher chosen first, key set later with a NULL cipher: the key argument is still the literal array */
    static const unsigned char fixed[16] = { 0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 1, 2, 3, 4, 5, 6, 7, 8 };
    EVP_EncryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, NULL, NULL);
    // ruleid: c-hardcoded-crypto-key
    return EVP_EncryptInit_ex(ctx, NULL, NULL, fixed, iv);
}

int mac_with_literal(const unsigned char *msg, size_t n, unsigned char *out, unsigned int *outlen) {
    // ruleid: c-hardcoded-crypto-key
    return HMAC(EVP_sha256(), "service-shared-secret", 21, msg, n, out, outlen) != NULL;
}
