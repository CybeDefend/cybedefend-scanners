// Annotated test file for c-weak-hash-signature. Deliberately vulnerable: do not run.
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/rsa.h>

void sign(EVP_MD_CTX *mctx, EVP_PKEY *pkey, X509 *cert, RSA *rsa, unsigned char *dgst) {
    // ruleid: c-weak-hash-signature
    EVP_DigestSignInit(mctx, NULL, EVP_sha1(), NULL, pkey);
    // ruleid: c-weak-hash-signature
    X509_sign(cert, pkey, EVP_md5());
    unsigned char sig[512]; unsigned int siglen;
    // ruleid: c-weak-hash-signature
    RSA_sign(NID_sha1, dgst, 20, sig, &siglen, rsa);
    // ok: c-weak-hash-signature
    EVP_DigestSignInit(mctx, NULL, EVP_sha256(), NULL, pkey);
    // ok: c-weak-hash-signature
    X509_sign(cert, pkey, EVP_sha384());
    // ok: c-weak-hash-signature
    RSA_sign(NID_sha256, dgst, 32, sig, &siglen, rsa);
    /* hashing for a checksum, not a signature */
    unsigned char md[16];
    // ok: c-weak-hash-signature
    EVP_Digest(dgst, 32, md, NULL, EVP_md5(), NULL);
}

void more(EVP_MD_CTX *mctx, EVP_PKEY *pkey, EVP_PKEY_CTX *pctx, X509_REQ *req, RSA *rsa, unsigned char *d) {
    // ruleid: c-weak-hash-signature
    EVP_DigestVerifyInit(mctx, NULL, EVP_sha1(), NULL, pkey);
    // ruleid: c-weak-hash-signature
    X509_REQ_sign(req, pkey, EVP_sha1());
    // ruleid: c-weak-hash-signature
    EVP_PKEY_CTX_set_signature_md(pctx, EVP_md5());
    unsigned char sig[256]; unsigned int len;
    // ruleid: c-weak-hash-signature
    RSA_verify(NID_md5, d, 16, sig, 256, rsa);
    /* HMAC-SHA1 is not a signature */
    // ok: c-weak-hash-signature
    HMAC(EVP_sha1(), "k", 1, d, 16, sig, &len);
    // ok: c-weak-hash-signature
    EVP_DigestSignInit(mctx, NULL, NULL, NULL, pkey);
}


/* --- adversarial cases --- */
int sign_legacy_or_modern(EVP_MD_CTX *ctx, EVP_PKEY *key, X509 *cert) {
    // ruleid: c-weak-hash-signature
    int a = EVP_DigestSignInit(ctx, NULL, EVP_sha1(), NULL, key);
    // ok: c-weak-hash-signature
    int b = EVP_DigestSignInit(ctx, NULL, EVP_sha256(), NULL, key);
    // ok: c-weak-hash-signature
    int c = X509_sign(cert, key, EVP_sha384());
    /* a plain digest for a cache key is not a signature */
    // ok: c-weak-hash-signature
    const EVP_MD *etag = EVP_md5();
    return a + b + c + (etag != NULL);
}
