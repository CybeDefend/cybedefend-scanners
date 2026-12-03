<?php
// Annotated test file for php-tainted-variable-extraction. Deliberately vulnerable: do not run.

function legacyPage()
{
    $is_admin = false;
    // ruleid: php-tainted-variable-extraction
    extract($_GET);
    // ruleid: php-tainted-variable-extraction
    extract($_POST, EXTR_OVERWRITE);
    // ruleid: php-tainted-variable-extraction
    extract($_REQUEST, EXTR_SKIP);
    // ruleid: php-tainted-variable-extraction
    parse_str($_SERVER['QUERY_STRING']);
    $name = $_GET['var'];
    // Variable variables are not matched: the engine does not see the name variable inside $$name.
    // todoruleid: php-tainted-variable-extraction
    $$name = $_GET['value'];
    return $is_admin;
}

function laravel(\Illuminate\Http\Request $request)
{
    // ruleid: php-tainted-variable-extraction
    extract($request->all());
}

function safe(array $row)
{
    // ok: php-tainted-variable-extraction
    parse_str($_SERVER['QUERY_STRING'], $params);
    // ok: php-tainted-variable-extraction
    extract($_GET, EXTR_PREFIX_ALL, 'in');
    // ok: php-tainted-variable-extraction
    extract($row);
    // ok: php-tainted-variable-extraction
    extract(['title' => 'Home', 'items' => []]);
    $name = $_GET['name'] ?? '';
    return $params + [$name];
}

// ---- Adversarial cases ----
function adv5_e1() {
  // ruleid: php-tainted-variable-extraction
  extract($_POST); }
function adv5_e3() {
  // ruleid: php-tainted-variable-extraction
  parse_str($_SERVER['QUERY_STRING']); }
function adv5_e4() {
  // ruleid: php-tainted-variable-extraction
  foreach ($_GET as $k => $v) { $$k = $v; } }
function adv5_ve1() {
  // ruleid: php-tainted-variable-extraction
  foreach ($_GET as $k => $v) { $$k = $v; } }
function adv5_ve2() {
  // ok: php-tainted-variable-extraction
  foreach ($_POST as $key => $value) { if (in_array($key, ['a', 'b'])) { $$key = $value; } } }
function adv5_ve3($cfg) {
  // ok: php-tainted-variable-extraction
  foreach ($cfg as $k => $v) { $$k = $v; } }
function adv5_ve4() {
  // ruleid: php-tainted-variable-extraction
  foreach ($_REQUEST as $k => $v) { ${$k} = trim($v); } }
function adv5_ve5() {
  // ok: php-tainted-variable-extraction
  foreach ($_POST as $key => $value) { if (isset($defaults[$key])) { $$key = $value; } } }
