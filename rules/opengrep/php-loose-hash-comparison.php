<?php
// Annotated test file for php-loose-hash-comparison. Deliberately vulnerable: do not run.

function checkSignature($payload, $secret)
{
    // ruleid: php-loose-hash-comparison
    if (hash_hmac('sha256', $payload, $secret) == $_SERVER['HTTP_X_SIGNATURE']) {
        return true;
    }
    // ruleid: php-loose-hash-comparison
    if ($_COOKIE['remember'] != md5($user->id . $secret)) {
        return false;
    }
    // ruleid: php-loose-hash-comparison
    return sha1($_POST['password'] . $salt) == $row['password'];
}

function safe($payload, $secret, $given, $a, $b)
{
    // ok: php-loose-hash-comparison
    $ok = hash_equals(hash_hmac('sha256', $payload, $secret), $given);
    // ok: php-loose-hash-comparison
    $strict = md5($payload) === $given;
    // ok: php-loose-hash-comparison
    $empty = md5($payload) == '';
    // ok: php-loose-hash-comparison
    $same = md5($a) == md5($b);
    // ok: php-loose-hash-comparison
    $count = count($a) == $b;
    return [$ok, $strict, $empty, $same, $count];
}

// ---- Adversarial cases ----
function adv5_lc1($hash, $input) {
  // ruleid: php-loose-hash-comparison
  if (md5($input) == $hash) { return true; } }
function adv5_lc2($hash, $input) {
  // ok: php-loose-hash-comparison
  if (hash_equals($hash, md5($input))) { return true; } }
function adv5_lc3($a) {
  // ruleid: php-loose-hash-comparison
  return hash('sha256', $a) != $_POST['sig']; }
