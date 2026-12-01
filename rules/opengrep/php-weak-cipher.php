<?php
// Annotated test file for php-weak-cipher. Deliberately vulnerable: do not run.

function encryptLegacy($data, $key, $iv)
{
    // ruleid: php-weak-cipher
    $a = openssl_encrypt($data, 'aes-256-ecb', $key);
    // ruleid: php-weak-cipher
    $b = openssl_encrypt($data, 'des-ede3-cbc', $key, 0, $iv);
    // ruleid: php-weak-cipher
    $c = openssl_decrypt($data, 'BF-CBC', $key, 0, $iv);
    // ruleid: php-weak-cipher
    $d = openssl_encrypt($data, 'rc4', $key);
    // ruleid: php-weak-cipher
    $e = mcrypt_encrypt(MCRYPT_RIJNDAEL_128, $key, $data, MCRYPT_MODE_CBC, $iv);
    return [$a, $b, $c, $d, $e];
}

function modern($data, $key)
{
    $iv = random_bytes(openssl_cipher_iv_length('aes-256-gcm'));
    // ok: php-weak-cipher
    $a = openssl_encrypt($data, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);
    // ok: php-weak-cipher
    $b = openssl_encrypt($data, 'aes-256-cbc', $key, 0, $iv);
    // ok: php-weak-cipher
    $c = openssl_encrypt($data, 'chacha20-poly1305', $key, 0, $iv, $tag);
    // ok: php-weak-cipher
    $d = sodium_crypto_secretbox($data, random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES), $key);
    return [$a, $b, $c, $d];
}
