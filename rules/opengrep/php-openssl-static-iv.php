<?php
// Annotated test file for php-openssl-static-iv. Deliberately vulnerable: do not run.

function encryptStatic($data, $key)
{
    // ruleid: php-openssl-static-iv
    $a = openssl_encrypt($data, 'aes-256-cbc', $key, 0, '1234567890123456');
    // ruleid: php-openssl-static-iv
    $b = openssl_encrypt($data, 'aes-256-cbc', $key, OPENSSL_RAW_DATA, str_repeat("\0", 16));
    return [$a, $b];
}

function encryptConstVar($data, $key)
{
    $iv = 'abcdefghijklmnop';
    // ruleid: php-openssl-static-iv
    return openssl_encrypt($data, 'aes-128-cbc', $key, 0, $iv);
}

function safe($data, $key, $storedIv)
{
    $iv = random_bytes(16);
    // ok: php-openssl-static-iv
    $a = openssl_encrypt($data, 'aes-256-cbc', $key, 0, $iv);
    // ok: php-openssl-static-iv
    $b = openssl_decrypt($data, 'aes-256-cbc', $key, 0, '1234567890123456');
    // ok: php-openssl-static-iv
    $c = openssl_encrypt($data, 'aes-256-cbc', $key, 0, $storedIv);
    // ok: php-openssl-static-iv
    $d = openssl_encrypt($data, 'aes-256-ecb', $key, 0, '');
    return [$a, $b, $c, $d];
}

function reassigned($data, $key)
{
    $iv = '';
    $iv = random_bytes(16);
    // ok: php-openssl-static-iv
    return openssl_encrypt($data, 'aes-256-cbc', $key, 0, $iv);
}

// ---- Adversarial cases ----
function adv5_iv1($d, $key) {
  // ruleid: php-openssl-static-iv
  return openssl_encrypt($d, 'aes-256-cbc', $key, 0, '1234567890123456'); }
function adv5_iv2($d, $key) {
  // ruleid: php-openssl-static-iv
  $iv = str_repeat("\0", 16); return openssl_encrypt($d, 'aes-256-cbc', $key, 0, $iv); }
function adv5_iv3($d, $key) {
  // ok: php-openssl-static-iv
  $iv = random_bytes(16); return openssl_encrypt($d, 'aes-256-cbc', $key, 0, $iv); }
function adv5_iv4($d, $key) {
  // ok: php-openssl-static-iv
  $iv = openssl_random_pseudo_bytes(openssl_cipher_iv_length('aes-256-cbc')); return openssl_encrypt($d, 'aes-256-cbc', $key, 0, $iv); }
