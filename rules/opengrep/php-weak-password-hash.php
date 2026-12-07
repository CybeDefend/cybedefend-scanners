<?php
// Annotated test file for php-weak-password-hash. Deliberately vulnerable: do not run.

function register(PDO $pdo)
{
    $password = $_POST['password'];
    // ruleid: php-weak-password-hash
    $hash = md5($password);
    // ruleid: php-weak-password-hash
    $hash2 = sha1($salt . $password);
    // ruleid: php-weak-password-hash
    $hash3 = hash('sha256', $_POST['new_password']);
    // ruleid: php-weak-password-hash
    $user->pass = md5($user->plainPassword);
    return [$hash, $hash2, $hash3];
}

function login($row)
{
    // ruleid: php-weak-password-hash
    return $row['password_hash'] === md5($_POST['passwd']);
}

function safe($user, $token)
{
    // ok: php-weak-password-hash
    $hash = password_hash($_POST['password'], PASSWORD_DEFAULT);
    // ok: php-weak-password-hash
    $ok = password_verify($_POST['password'], $user->password);
    // ok: php-weak-password-hash
    $cacheKey = md5($user->email);
    // ok: php-weak-password-hash
    $etag = sha1($content);
    // ok: php-weak-password-hash
    $resetKey = hash('sha256', $passwordResetToken);
    // ok: php-weak-password-hash
    $policy = md5($passwordPolicy);
    // ok: php-weak-password-hash
    $same = hash_equals($user->password, hash_hmac('sha256', $password, $key));
    // ok: php-weak-password-hash
    $prehashed = $this->hasher->hash(sha1($password) . $password);
    // ok: php-weak-password-hash
    $bcrypt = password_hash(hash('sha384', $password, true), PASSWORD_BCRYPT);
    return [$hash, $ok, $cacheKey, $etag, $resetKey, $policy, $same, $prehashed, $bcrypt];
}

// ---- Adversarial cases ----
function adv5_h1($p) {
  // ruleid: php-weak-password-hash
  $hash = md5($p['password']); }
function adv5_h2($password) {
  // ruleid: php-weak-password-hash
  $h = sha1($password . $salt); }
function adv5_h3($password) {
  // ok: php-weak-password-hash
  $h = password_hash($password, PASSWORD_DEFAULT); }
function adv5_h4($file) {
  // ok: php-weak-password-hash
  $etag = md5_file($file); $k = md5($url); }
function adv5_h5($password) {
  // ruleid: php-weak-password-hash
  $h = hash('sha256', $password); }
