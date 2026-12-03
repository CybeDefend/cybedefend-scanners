<?php
// Annotated test file for php-tainted-code-injection. Deliberately vulnerable: do not run.

use Symfony\Component\ExpressionLanguage\ExpressionLanguage;
use Symfony\Component\HttpFoundation\Request;

function dispatch()
{
    $action = $_GET['action'];
    // ruleid: php-tainted-code-injection
    call_user_func($action, $_GET['arg']);
    // ruleid: php-tainted-code-injection
    $action($_GET['arg']);
    // ruleid: php-tainted-code-injection
    return array_map($_POST['callback'], [1, 2, 3]);
}

function factory(Request $request)
{
    $class = $request->query->get('type');
    // ruleid: php-tainted-code-injection
    $handler = new $class();
    // ruleid: php-tainted-code-injection
    usort($items, $request->request->get('sorter'));
    // ruleid: php-tainted-code-injection
    call_user_func_array([$handler, 'run'], []) && call_user_func_array($request->get('fn'), []);
    return $handler;
}

function rules(Request $request)
{
    $language = new ExpressionLanguage();
    // ruleid: php-tainted-code-injection
    return $language->evaluate($request->query->get('rule'), ['user' => null]);
}

function allowlisted()
{
    $ops = [
        'add' => fn ($a, $b) => $a + $b,
        'mul' => fn ($a, $b) => $a * $b,
    ];
    $op = $_POST['op'];
    if (!isset($ops[$op])) {
        return null;
    }
    // ok: php-tainted-code-injection
    return $ops[$op]((float) $_POST['a'], (float) $_POST['b']);
}

function allowlistedName()
{
    $fn = $_GET['fn'];
    if (!in_array($fn, ['strtoupper', 'strtolower'], true)) {
        return null;
    }
    // ok: php-tainted-code-injection
    return call_user_func($fn, 'text');
}

function prefixed()
{
    // ok: php-tainted-code-injection
    $handler = 'handle_' . $_GET['step'];
    // ok: php-tainted-code-injection
    call_user_func('handle_' . $_GET['step']);
    // ok: php-tainted-code-injection
    return call_user_func($handler);
}

function suffixed()
{
    // ok: php-tainted-code-injection
    $controller = 'App\\Controller\\' . ucfirst($_GET['c']) . 'Controller';
    // ok: php-tainted-code-injection
    return new $controller();
}

function suffixOnly()
{
    $class = $_GET['type'] . 'Report';
    // ruleid: php-tainted-code-injection
    return new $class((int) $_GET['id']);
}

function constantCallables(array $items, $config)
{
    // ok: php-tainted-code-injection
    usort($items, 'strcmp');
    // ok: php-tainted-code-injection
    $mapped = array_map('trim', $_POST['names']);
    // ok: php-tainted-code-injection
    $cb = $config['formatter'];
    // ok: php-tainted-code-injection
    return $cb($mapped);
}

function expressionFromConfig(ExpressionLanguage $language, array $rule)
{
    // ok: php-tainted-code-injection
    return $language->evaluate($rule['condition'], ['value' => $_GET['v']]);
}

// ---- Adversarial cases ----
function adv5_c2() {
  // ruleid: php-tainted-code-injection
  $f = $_GET['fn']; $f($_GET['arg']); }
function adv5_c3() {
  // ruleid: php-tainted-code-injection
  call_user_func($_GET['cb'], 1); }
function adv5_c7() {
  // ruleid: php-tainted-code-injection
  array_map($_GET['cb'], [1]); }
function adv5_c8() {
  // ruleid: php-tainted-code-injection
  $o = new $_GET['class'](); }
