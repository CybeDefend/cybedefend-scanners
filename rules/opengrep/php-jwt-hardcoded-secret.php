<?php
// Annotated test file for php-jwt-hardcoded-secret. Deliberately vulnerable: do not run.

use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use Lcobucci\JWT\Configuration;
use Lcobucci\JWT\Signer\Hmac\Sha256;
use Lcobucci\JWT\Signer\Key\InMemory;

class TokenService
{
    const SECRET = 'change-me-please-this-is-the-signing-key';

    public function issue(array $claims): string
    {
        // ruleid: php-jwt-hardcoded-secret
        return JWT::encode($claims, 'my-hardcoded-signing-secret', 'HS256');
    }

    public function issueConst(array $claims): string
    {
        // ruleid: php-jwt-hardcoded-secret
        return JWT::encode($claims, self::SECRET, 'HS256');
    }

    public function verify(string $jwt)
    {
        // ruleid: php-jwt-hardcoded-secret
        return JWT::decode($jwt, new Key("my-hardcoded-signing-secret", 'HS256'));
    }

    public function lcobucci(): Configuration
    {
        // ruleid: php-jwt-hardcoded-secret
        return Configuration::forSymmetricSigner(new Sha256(), InMemory::plainText('a-very-long-hardcoded-secret-value-1234'));
    }

    public function fromEnv(array $claims): string
    {
        // ok: php-jwt-hardcoded-secret
        return JWT::encode($claims, getenv('JWT_SECRET'), 'HS256');
    }

    public function fromConfig(string $jwt)
    {
        // ok: php-jwt-hardcoded-secret
        return JWT::decode($jwt, new Key(config('jwt.secret'), 'HS256'));
    }

    public function fromProperty(): Configuration
    {
        // ok: php-jwt-hardcoded-secret
        return Configuration::forSymmetricSigner(new Sha256(), InMemory::plainText($this->secret));
    }

    public function asymmetric(string $jwt)
    {
        // ok: php-jwt-hardcoded-secret
        return JWT::decode($jwt, new Key(file_get_contents('/run/secrets/jwt.pub'), 'RS256'));
    }
}

// ---- Adversarial cases ----
function adv5_jw1($p) {
  // ruleid: php-jwt-hardcoded-secret
  return \Firebase\JWT\JWT::encode($p, 'my-jwt-secret', 'HS256'); }
function adv5_jw2($p) {
  // ok: php-jwt-hardcoded-secret
  return JWT::encode($p, $_ENV['JWT_SECRET'], 'HS256'); }
function adv5_jw3($t) {
  // ruleid: php-jwt-hardcoded-secret
  return JWT::decode($t, new Key('s3cr3t-key-value', 'HS256')); }
