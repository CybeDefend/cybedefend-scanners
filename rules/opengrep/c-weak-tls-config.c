// Annotated test file for c-weak-tls-config. Deliberately vulnerable: do not run.
#include <openssl/ssl.h>
#include <curl/curl.h>

void contexts(CURL *h) {
    // ruleid: c-weak-tls-config
    SSL_CTX *a = SSL_CTX_new(SSLv3_client_method());
    // ruleid: c-weak-tls-config
    SSL_CTX *b = SSL_CTX_new(TLSv1_method());
    // ok: c-weak-tls-config
    SSL_CTX *c = SSL_CTX_new(TLS_client_method());
    // ok: c-weak-tls-config
    SSL_CTX *d = SSL_CTX_new(SSLv23_method());
    // ruleid: c-weak-tls-config
    SSL_CTX_set_min_proto_version(c, TLS1_VERSION);
    // ok: c-weak-tls-config
    SSL_CTX_set_min_proto_version(c, TLS1_2_VERSION);
    // ruleid: c-weak-tls-config
    SSL_CTX_set_cipher_list(c, "ALL:RC4-SHA:DES-CBC3-SHA");
    // ruleid: c-weak-tls-config
    SSL_CTX_set_cipher_list(c, "DEFAULT:@SECLEVEL=0");
    // ok: c-weak-tls-config
    SSL_CTX_set_cipher_list(c, "HIGH:!aNULL:!MD5:!RC4");
    // ok: c-weak-tls-config
    SSL_CTX_set_cipher_list(c, "ECDHE+AESGCM:ECDHE+CHACHA20");
    // ruleid: c-weak-tls-config
    curl_easy_setopt(h, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_0);
    // ok: c-weak-tls-config
    curl_easy_setopt(h, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2);
}


/* --- adversarial cases --- */
void floors(SSL_CTX *ctx, CURL *h) {
    // ruleid: c-weak-tls-config
    SSL_CTX_set_min_proto_version(ctx, TLS1_1_VERSION);
    // ok: c-weak-tls-config
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    // ok: c-weak-tls-config
    SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
    // ok: c-weak-tls-config
    curl_easy_setopt(h, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2);
    // ruleid: c-weak-tls-config
    curl_easy_setopt(h, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_0);
    // ok: c-weak-tls-config
    const SSL_METHOD *m = TLS_method();
    use(m);
}
