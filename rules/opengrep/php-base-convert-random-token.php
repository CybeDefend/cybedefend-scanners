<?php
// Annotated test file for php-base-convert-random-token. Deliberately vulnerable: do not run.

function token()
{
    // ruleid: php-base-convert-random-token
    $a = base_convert(bin2hex(random_bytes(16)), 16, 36);
    // ruleid: php-base-convert-random-token
    $b = base_convert(bin2hex(openssl_random_pseudo_bytes(32)), 16, 36);
    return [$a, $b];
}

function safe($id)
{
    // ok: php-base-convert-random-token
    $a = base_convert(bin2hex(random_bytes(4)), 16, 36);
    // ok: php-base-convert-random-token
    $b = bin2hex(random_bytes(16));
    // ok: php-base-convert-random-token
    $c = base_convert($id, 10, 36);
    return [$a, $b, $c];
}

// ---- Adversarial cases ----
function adv5_tok6() {
  // ruleid: php-base-convert-random-token
  $token = base_convert(bin2hex(random_bytes(16)), 16, 36); }
