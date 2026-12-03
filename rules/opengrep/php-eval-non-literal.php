<?php
// Annotated test file for php-eval-non-literal. Deliberately vulnerable: do not run.

function calc()
{
    $expr = $_GET['expr'];
    // ruleid: php-eval-non-literal
    return eval('return ' . $expr . ';');
}

function fromTemplate(string $code)
{
    // ruleid: php-eval-non-literal
    eval($code);
}

function interpolated($name)
{
    // ruleid: php-eval-non-literal
    eval("\$result = strtoupper('$name');");
}

function legacyLambda($body)
{
    // ruleid: php-eval-non-literal
    $f = create_function('$a', $body);
    return $f;
}

function legacyAssert($check)
{
    // ruleid: php-eval-non-literal
    assert('$value > ' . $check);
    // ruleid: php-eval-non-literal
    assert("$check > 0");
}

function constantCode()
{
    // ok: php-eval-non-literal
    eval('return 1 + 1;');
    // ok: php-eval-non-literal
    eval("return PHP_VERSION;");
}

function constantLambda()
{
    // ok: php-eval-non-literal
    return create_function('$a', 'return $a * 2;');
}

function realAssert($value)
{
    // ok: php-eval-non-literal
    assert($value > 0);
    // ok: php-eval-non-literal
    assert(is_int($value), 'value must be an int');
}

class Calculator
{
    public function eval($expression)
    {
        // ok: php-eval-non-literal
        return $this->parser->eval($expression);
    }
}

function safeParse($json)
{
    // ok: php-eval-non-literal
    return json_decode($json, true);
}

// The word eval($x) in a comment or a string is not a call.
// ok: php-eval-non-literal
$doc = 'never call eval($input) on user data';

// ---- Adversarial cases ----
function adv5_ev1($code) {
  // ruleid: php-eval-non-literal
  eval($code); }
function adv5_ev2() {
  // ok: php-eval-non-literal
  eval('return 1;'); }
