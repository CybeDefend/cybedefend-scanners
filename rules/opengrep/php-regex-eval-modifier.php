<?php
// Annotated test file for php-regex-eval-modifier. Deliberately vulnerable: do not run.

function legacyTemplate($text)
{
    // ruleid: php-regex-eval-modifier
    return preg_replace('/\{(\w+)\}/e', '$vars["\\1"]', $text);
}

function legacyUpper($text)
{
    // ruleid: php-regex-eval-modifier
    return preg_replace("#<b>(.*?)</b>#ie", "strtoupper('\\1')", $text);
}

function legacyMb($text)
{
    // ruleid: php-regex-eval-modifier
    return mb_ereg_replace('([a-z]+)', 'strtoupper("\\1")', $text, 'e');
    // ruleid: php-regex-eval-modifier
    mb_regex_set_options('ie');
}

function modern($text, $vars)
{
    // ok: php-regex-eval-modifier
    return preg_replace_callback('/\{(\w+)\}/', fn ($m) => $vars[$m[1]] ?? '', $text);
}

function plainReplace($text)
{
    // ok: php-regex-eval-modifier
    $a = preg_replace('/\s+/', ' ', $text);
    // ok: php-regex-eval-modifier
    $b = preg_replace('/^name$/ims', 'x', $text);
    // ok: php-regex-eval-modifier
    $c = preg_replace('#/page/(\d+)#', '/p/$1', $text);
    // ok: php-regex-eval-modifier
    $d = preg_replace('/line/', 'value', $text);
    // ok: php-regex-eval-modifier
    return mb_ereg_replace('[a-z]+', 'x', $text, 'i');
}

// ---- Adversarial cases ----
function adv5_re1($s, $r) {
  // ruleid: php-regex-eval-modifier
  return preg_replace('/(\w+)/e', 'strtoupper("$1")', $s); }
function adv5_re2($s) {
  // ok: php-regex-eval-modifier
  return preg_replace('/(\w+)/i', 'x', $s); }
