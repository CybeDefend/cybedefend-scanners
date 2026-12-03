// Annotated test file for c-tls-verification-disabled. Deliberately vulnerable: do not run.
#include <curl/curl.h>
#include <openssl/ssl.h>
#include <mbedtls/ssl.h>

void fetch(const char *url) {
    CURL *h = curl_easy_init();
    curl_easy_setopt(h, CURLOPT_URL, url);
    // ruleid: c-tls-verification-disabled
    curl_easy_setopt(h, CURLOPT_SSL_VERIFYPEER, 0L);
    // ruleid: c-tls-verification-disabled
    curl_easy_setopt(h, CURLOPT_SSL_VERIFYHOST, 0);
    // ok: c-tls-verification-disabled
    curl_easy_setopt(h, CURLOPT_SSL_VERIFYPEER, 1L);
    // ok: c-tls-verification-disabled
    curl_easy_setopt(h, CURLOPT_SSL_VERIFYHOST, 2L);
    curl_easy_perform(h);
}

void fetch_configurable(CURL *h, struct opts *o) {
    /* turned off only when the user asked for it */
    if (o->insecure) {
        // ok: c-tls-verification-disabled
        curl_easy_setopt(h, CURLOPT_SSL_VERIFYPEER, 0L);
    }
    // ok: c-tls-verification-disabled
    curl_easy_setopt(h, CURLOPT_SSL_VERIFYPEER, o->verify_peer ? 1L : 0L);
}

SSL_CTX *client_ctx(void) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    // ruleid: c-tls-verification-disabled
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    return ctx;
}

SSL_CTX *server_ctx(void) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    /* a server that does not ask clients for a certificate */
    // ok: c-tls-verification-disabled
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    return ctx;
}

void server_conn(SSL *ssl) {
    // ok: c-tls-verification-disabled
    SSL_set_verify(ssl, SSL_VERIFY_NONE, NULL);
}

SSL_CTX *verifying_client(void) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    // ok: c-tls-verification-disabled
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    return ctx;
}

static int accept_all(int ok, X509_STORE_CTX *store) { return 1; }

void trust_everything(SSL_CTX *ctx) {
    // ruleid: c-tls-verification-disabled
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, accept_all);
}

static int pinned(int ok, X509_STORE_CTX *store) { return ok && check_pin(store); }

void pinning(SSL_CTX *ctx) {
    // ok: c-tls-verification-disabled
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, pinned);
}

int mbed_client(mbedtls_ssl_config *conf) {
    int ret;
    if ((ret = mbedtls_ssl_config_defaults(conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT)) != 0)
        return ret;
    // ruleid: c-tls-verification-disabled
    mbedtls_ssl_conf_authmode(conf, MBEDTLS_SSL_VERIFY_NONE);
    return 0;
}

int mbed_server(mbedtls_ssl_config *conf) {
    mbedtls_ssl_config_defaults(conf, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
    // ok: c-tls-verification-disabled
    mbedtls_ssl_conf_authmode(conf, MBEDTLS_SSL_VERIFY_NONE);
    return 0;
}


/* --- adversarial cases --- */
void fetch_plain(CURL *h, int skip_checks) {
    // ruleid: c-tls-verification-disabled
    curl_easy_setopt(h, CURLOPT_SSL_VERIFYHOST, 0L);
    // ok: c-tls-verification-disabled
    curl_easy_setopt(h, CURLOPT_SSL_VERIFYPEER, 1L);
    // ok: c-tls-verification-disabled
    curl_easy_setopt(h, CURLOPT_SSL_VERIFYHOST, 2L);
    // ok: c-tls-verification-disabled
    curl_easy_setopt(h, CURLOPT_FOLLOWLOCATION, 0L);
}

void server_side_optional_client_cert(void) {
    SSL_CTX *srv = SSL_CTX_new(TLS_server_method());
    /* a server that does not ask clients for a certificate: the normal setup */
    // ok: c-tls-verification-disabled
    SSL_CTX_set_verify(srv, SSL_VERIFY_NONE, NULL);
}

void client_no_checks(void) {
    SSL_CTX *cli = SSL_CTX_new(TLS_client_method());
    // ruleid: c-tls-verification-disabled
    SSL_CTX_set_verify(cli, SSL_VERIFY_NONE, NULL);
}

void client_with_checks(void) {
    SSL_CTX *cli = SSL_CTX_new(TLS_client_method());
    // ok: c-tls-verification-disabled
    SSL_CTX_set_verify(cli, SSL_VERIFY_PEER, NULL);
}
