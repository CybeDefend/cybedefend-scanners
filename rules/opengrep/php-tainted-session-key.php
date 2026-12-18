<?php
// Annotated test file for php-tainted-session-key. Deliberately vulnerable: do not run.

function savePreference()
{
    $key = $_GET['key'];
    // ruleid: php-tainted-session-key
    $_SESSION[$key] = $_GET['value'];
    // ruleid: php-tainted-session-key
    $_SESSION['pref_' . $_POST['name']] = true;
}

function safe()
{
    // ok: php-tainted-session-key
    $_SESSION['theme'] = $_GET['theme'];
    $key = $_GET['key'];
    if (!in_array($key, ['theme', 'lang'], true)) {
        return;
    }
    // ok: php-tainted-session-key
    $_SESSION[$key] = $_GET['value'];
    // ok: php-tainted-session-key
    $value = $_SESSION[$_GET['key']] ?? null;
    return $value;
}

// ---- Adversarial cases ----
function adv5_ss1() {
  // ruleid: php-tainted-session-key
  $_SESSION[$_GET['k']] = $_GET['v']; }

// Flows across functions and classes (cross-file taint analysis, Opengrep 2.1).
trait TaintedSessionKeyFlowTrait
{
    public function runFromTrait($v)
    {
        // ruleid: php-tainted-session-key
        $_SESSION[$v] = true;
    }
}

class TaintedSessionKeyFlowController
{
    use TaintedSessionKeyFlowTrait;

    private TaintedSessionKeyFlowService $service;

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
        // ruleid: php-tainted-session-key
        $_SESSION[$v] = true;
    }

    public function valueThroughMethod()
    {
        $v = $this->sameValue($_GET['value']);
        // ruleid: php-tainted-session-key
        $_SESSION[$v] = true;
    }

    public function constantReturnedByMethod()
    {
        $v = $this->fixedValue($_GET['value']);
        // ok: php-tainted-session-key
        $_SESSION[$v] = true;
    }

    public function numberReturnedByMethod()
    {
        $v = $this->numericValue($_GET['value']);
        // ok: php-tainted-session-key
        $_SESSION[$v] = true;
    }

    public function sinkInService()
    {
        $this->service->run($_GET['value']);
    }

    public function sinkInStaticMethod()
    {
        TaintedSessionKeyFlowService::runStatic($_GET['value']);
    }

    public function numberGivenToService()
    {
        $this->service->runChecked((int) $_GET['value']);
    }

    private function runWith($v)
    {
        // ruleid: php-tainted-session-key
        $_SESSION[$v] = true;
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

class TaintedSessionKeyFlowService
{
    public function run($v)
    {
        // ruleid: php-tainted-session-key
        $_SESSION[$v] = true;
    }

    public static function runStatic($v)
    {
        // ruleid: php-tainted-session-key
        $_SESSION[$v] = true;
    }

    public function runChecked($v)
    {
        // ok: php-tainted-session-key
        $_SESSION[$v] = true;
    }
}

function tainted_session_key_flow_function($v)
{
    // ruleid: php-tainted-session-key
    $_SESSION[$v] = true;
}

tainted_session_key_flow_function($_POST['value']);
