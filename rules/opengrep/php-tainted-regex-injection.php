<?php
// Annotated test file for php-tainted-regex-injection. Deliberately vulnerable: do not run.

function filterNames(array $names)
{
    $pattern = $_GET['pattern'];
    // ruleid: php-tainted-regex-injection
    $matches = preg_grep('/' . $pattern . '/', $names);
    // ruleid: php-tainted-regex-injection
    $ok = preg_match("/^{$_GET['prefix']}/", 'value');
    // ruleid: php-tainted-regex-injection
    $out = preg_replace($_POST['find'], $_POST['replace'], 'text');
    return [$matches, $ok, $out];
}

function safe(array $names)
{
    $term = preg_quote($_GET['q'], '/');
    // ok: php-tainted-regex-injection
    $a = preg_grep('/' . $term . '/i', $names);
    // ok: php-tainted-regex-injection
    $b = preg_match('/^[a-z0-9]+$/', $_GET['slug']);
    // ok: php-tainted-regex-injection
    $c = preg_replace('/\s+/', ' ', $_POST['text']);
    return [$a, $b, $c];
}

// ---- Adversarial cases ----
function adv5_rg1() {
  // ruleid: php-tainted-regex-injection
  preg_match('/' . $_GET['p'] . '/', 'subject'); }
function adv5_rg2() {
  // ok: php-tainted-regex-injection
  preg_match('/' . preg_quote($_GET['p'], '/') . '/', 'subject'); }
