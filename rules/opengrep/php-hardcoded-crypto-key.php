<?php
// Annotated test file for php-hardcoded-crypto-key. Deliberately vulnerable: do not run.

class Vault
{
    const ENCRYPTION_KEY = 'f3a9c1d2e4b5a6978877665544332211';
    const CACHE_PREFIX = 'vault_';

    public function encrypt(string $plain, string $iv): string
    {
        // ruleid: php-hardcoded-crypto-key
        return openssl_encrypt($plain, 'aes-256-cbc', 'my-very-secret-key-0123456789abc', 0, $iv);
    }

    public function decrypt(string $cipher, string $iv): string
    {
        // ruleid: php-hardcoded-crypto-key
        return openssl_decrypt($cipher, 'aes-256-cbc', self::ENCRYPTION_KEY, 0, $iv);
    }

    public function sign(string $payload): string
    {
        // A fixed HMAC key is often a domain-separation label, not a secret: not reported.
        // ok: php-hardcoded-crypto-key
        return hash_hmac('sha256', $payload, "webhook-signing-secret");
    }

    public function box(string $msg, string $nonce): string
    {
        // ruleid: php-hardcoded-crypto-key
        return sodium_crypto_secretbox($msg, $nonce, 'abcdefghijklmnopqrstuvwxyz012345');
    }

    public function fromEnv(string $plain, string $iv): string
    {
        // ok: php-hardcoded-crypto-key
        return openssl_encrypt($plain, 'aes-256-gcm', getenv('APP_KEY'), 0, $iv, $tag);
    }

    public function fromProperty(string $payload): string
    {
        // ok: php-hardcoded-crypto-key
        return hash_hmac('sha256', $payload, $this->secret);
    }

    public function cacheKey(string $payload): string
    {
        // ok: php-hardcoded-crypto-key
        return hash_hmac('sha256', $payload, self::CACHE_PREFIX);
    }

    public function generated(string $msg, string $nonce): string
    {
        $key = sodium_crypto_secretbox_keygen();
        // ok: php-hardcoded-crypto-key
        return sodium_crypto_secretbox($msg, $nonce, $key);
    }
}

// ---- Adversarial cases ----
function adv5_hk1($d) {
  // ruleid: php-hardcoded-crypto-key
  return openssl_encrypt($d, 'aes-256-cbc', 'my-secret-encryption-key-123456', 0, $iv); }
function adv5_hk2($d) {
  // ok: php-hardcoded-crypto-key
  return openssl_encrypt($d, 'aes-256-cbc', getenv('APP_KEY'), 0, $iv); }
function adv5_hk3($d) {
  // ruleid: php-hardcoded-crypto-key
  $key = 'hardcodedkey0123456789abcdef0123'; return openssl_decrypt($d, 'aes-256-gcm', $key, 0, $iv, $tag); }
