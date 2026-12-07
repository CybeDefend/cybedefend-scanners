<?php
// Annotated test file for php-regex-redos. Deliberately vulnerable: do not run.

function classic($value) {
    // ruleid: php-regex-redos
    return preg_match('/^(a+)+$/', $value);
}

function words($value) {
    // ruleid: php-regex-redos
    return preg_match('~^(\w+\s?)*$~u', $value);
}

function email($value) {
    // ruleid: php-regex-redos
    return preg_match("/^([a-zA-Z0-9_.-]+)*@example\\.com$/i", $value);
}

function strip($value) {
    // ruleid: php-regex-redos
    return preg_replace('#<!--(.|\s)*-->#', '', $value);
}

function parts($value) {
    // ruleid: php-regex-redos
    return preg_split('/(?:\s*\w+)*;/', $value);
}

function rooted($value) {
    // ruleid: php-regex-redos
    return \preg_match_all('/(\d*)*x/', $value, $m);
}

function domain($value) {
    // ok: php-regex-redos
    return preg_match('/^([a-z0-9-]+\.)+[a-z]{2,}$/', $value);
}

function separated($value) {
    // ok: php-regex-redos
    return preg_match('/^(\w+\s+)*$/', $value);
}

function possessive($value) {
    // ok: php-regex-redos
    return preg_match('/^(\w++\s?)*$/', $value);
}

function atomic($value) {
    // ok: php-regex-redos
    return preg_match('/^(?>\w+\s?)*$/', $value);
}

function nothingAfter($value) {
    // Nothing after the group but the delimiter: the first attempt succeeds.
    // ok: php-regex-redos
    return preg_match('#(\d+)+#', $value);
}

function nothingAfterFlags($value) {
    // ok: php-regex-redos
    return preg_match('/(\w+)+/iu', $value);
}

function dynamic($value, $pattern) {
    // ok: php-regex-redos
    return preg_match($pattern, $value);
}

function methods($value) {
    // ok: php-regex-redos
    return preg_match('/^(GET|POST)+$/', $value);
}

// ---- Adversarial cases ----
function adv5_rd1($s) {
  // ruleid: php-regex-redos
  return preg_match('/^(a+)+$/', $s); }
function adv5_rd2($s) {
  // ok: php-regex-redos
  return preg_match('/^[a-z0-9_-]+$/', $s); }
function adv5_rd3($s) {
  // ruleid: php-regex-redos
  return preg_match('/^(\w+\s?)*$/', $s); }
