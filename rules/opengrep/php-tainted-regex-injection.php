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

// Flows across functions and classes (cross-file taint analysis, Opengrep 2.1).
trait TaintedRegexInjectionFlowTrait
{
    public function runFromTrait($v)
    {
        // ruleid: php-tainted-regex-injection
        preg_match('/' . $v . '/', 'value');
    }
}

class TaintedRegexInjectionFlowController
{
    use TaintedRegexInjectionFlowTrait;

    private TaintedRegexInjectionFlowService $service;

    public function sinkInTrait()
    {
        $this->runFromTrait($_GET['value']);
    }

    public function sinkInPrivateMethod()
    {
        $this->runWith($_GET['value']);
    }

    public function valueReturnedByMethod()
    {
        $v = $this->requestedValue();
        // ruleid: php-tainted-regex-injection
        preg_match('/' . $v . '/', 'value');
    }

    public function valueThroughMethod()
    {
        $v = $this->sameValue($_GET['value']);
        // ruleid: php-tainted-regex-injection
        preg_match('/' . $v . '/', 'value');
    }

    public function constantReturnedByMethod()
    {
        $v = $this->fixedValue($_GET['value']);
        // ok: php-tainted-regex-injection
        preg_match('/' . $v . '/', 'value');
    }

    public function numberReturnedByMethod()
    {
        $v = $this->numericValue($_GET['value']);
        // ok: php-tainted-regex-injection
        preg_match('/' . $v . '/', 'value');
    }

    public function sinkInService()
    {
        $this->service->run($_GET['value']);
    }

    public function sinkInStaticMethod()
    {
        TaintedRegexInjectionFlowService::runStatic($_GET['value']);
    }

    public function numberGivenToService()
    {
        $this->service->runChecked((int) $_GET['value']);
    }

    private function runWith($v)
    {
        // ruleid: php-tainted-regex-injection
        preg_match('/' . $v . '/', 'value');
    }

    private function requestedValue()
    {
        return $_GET['value'];
    }

    private function sameValue($value)
    {
        return $value;
    }

    private function fixedValue($value)
    {
        return 'fixed';
    }

    private function numericValue($value)
    {
        return (int) $value;
    }
}

class TaintedRegexInjectionFlowService
{
    public function run($v)
    {
        // ruleid: php-tainted-regex-injection
        preg_match('/' . $v . '/', 'value');
    }

    public static function runStatic($v)
    {
        // ruleid: php-tainted-regex-injection
        preg_match('/' . $v . '/', 'value');
    }

    public function runChecked($v)
    {
        // ok: php-tainted-regex-injection
        preg_match('/' . $v . '/', 'value');
    }
}

function tainted_regex_injection_flow_function($v)
{
    // ruleid: php-tainted-regex-injection
    preg_match('/' . $v . '/', 'value');
}

tainted_regex_injection_flow_function($_POST['value']);

// Request accessors of application frameworks: Roundcube, MediaWiki, Moodle.
function regex_framework_inputs($request, $subject)
{
    $name = rcube_utils::get_input_string('_name', rcube_utils::INPUT_POST);
    // ruleid: php-tainted-regex-injection
    preg_split("/{$name}:/", $subject);
    // ok: php-tainted-regex-injection
    preg_split('/' . preg_quote($name, '/') . ':/', $subject);
    $filter = $request->getVal('filter');
    // ruleid: php-tainted-regex-injection
    preg_match('/' . $filter . '/', $subject);
    $raw = optional_param('pattern', '', PARAM_RAW);
    // ruleid: php-tainted-regex-injection
    preg_match('#' . $raw . '#', $subject);
    $id = optional_param('id', 0, PARAM_INT);
    // ok: php-tainted-regex-injection
    preg_match('#^item' . $id . '$#', $subject);
}
