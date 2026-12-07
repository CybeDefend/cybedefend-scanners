<?php
// Annotated test file for php-weak-tls-version. Deliberately vulnerable: do not run.

function legacy_curl(string $url)
{
    $ch = curl_init($url);
    // ruleid: php-weak-tls-version
    curl_setopt($ch, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1);
    // ruleid: php-weak-tls-version
    curl_setopt_array($ch, [CURLOPT_SSLVERSION => CURL_SSLVERSION_SSLv3]);
    return curl_exec($ch);
}

function legacy_stream(string $host)
{
    $ctx = stream_context_create(['ssl' => [
        // ruleid: php-weak-tls-version
        'crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_0_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT,
    ]]);
    $s = stream_socket_client("tcp://$host:443", $errno, $errstr, 10, STREAM_CLIENT_CONNECT, $ctx);
    // ruleid: php-weak-tls-version
    stream_socket_enable_crypto($s, true, STREAM_CRYPTO_METHOD_SSLv23_CLIENT);
    return $s;
}

function modern(string $url)
{
    $ch = curl_init($url);
    // ok: php-weak-tls-version
    curl_setopt($ch, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2);
    // ok: php-weak-tls-version
    $ctx = stream_context_create(['ssl' => ['crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT]]);
    return [$ch, $ctx];
}

function feature_check()
{
    // ok: php-weak-tls-version
    if (defined('CURL_SSLVERSION_TLSv1_1')) {
        return true;
    }
    return false;
}

// ---- Adversarial cases ----
function adv5_tls6($c) {
  // ruleid: php-weak-tls-version
  curl_setopt($c, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_0); }
function adv5_tls7() {
  // ruleid: php-weak-tls-version
  $ctx = stream_context_create(['ssl' => ['crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_0_CLIENT]]); }
