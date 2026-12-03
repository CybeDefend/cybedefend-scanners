<?php
// Annotated test file for php-insecure-random-token. Deliberately vulnerable: do not run.

function issue($user)
{
    // ruleid: php-insecure-random-token
    $token = md5(uniqid(mt_rand(), true));
    // ruleid: php-insecure-random-token
    $user->reset_token = sha1(rand() . microtime());
    // ruleid: php-insecure-random-token
    $apiKey = substr(str_shuffle('abcdefghijklmnopqrstuvwxyz0123456789'), 0, 32);
    // ruleid: php-insecure-random-token
    $data['csrf_token'] = uniqid();
    // ruleid: php-insecure-random-token
    $password = 'Tmp' . mt_rand(100000, 999999);
    return [$token, $apiKey, $data, $password];
}

function safe($items)
{
    // ok: php-insecure-random-token
    $token = bin2hex(random_bytes(32));
    // ok: php-insecure-random-token
    $otp = random_int(100000, 999999);
    // ok: php-insecure-random-token
    $apiKey = Str::random(40);
    // ok: php-insecure-random-token
    $index = mt_rand(0, count($items) - 1);
    // ok: php-insecure-random-token
    $tokenLength = rand(16, 32);
    // ok: php-insecure-random-token
    $cacheId = uniqid('cache_');
    // ok: php-insecure-random-token
    $fileName = uniqid() . '.jpg';
    return [$token, $otp, $apiKey, $index, $tokenLength, $cacheId, $fileName];
}

// ---- Adversarial cases ----
function adv5_tok1() {
  // ruleid: php-insecure-random-token
  $token = md5(uniqid(rand(), true)); }
function adv5_tok2() {
  // ruleid: php-insecure-random-token
  $resetToken = substr(str_shuffle('abcdefghijklmnopqrstuvwxyz0123456789'), 0, 32); }
function adv5_tok3() {
  // ok: php-insecure-random-token
  $token = bin2hex(random_bytes(32)); }
function adv5_tok4() {
  // ruleid: php-insecure-random-token
  $apiKey = sha1(mt_rand() . time()); }
function adv5_tok5() {
  // ok: php-insecure-random-token
  $delay = mt_rand(1, 5); }
function adv5_tok7() {
  // ruleid: php-insecure-random-token
  $password = ''; for ($i = 0; $i < 8; $i++) { $password .= chr(rand(97, 122)); } }
function adv5_tok8() {
  // ruleid: php-insecure-random-token
  $csrf = uniqid(); $_SESSION['csrf_token'] = $csrf; }
