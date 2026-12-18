<?php
// Annotated test file for php-tainted-mail-header-injection. Deliberately vulnerable: do not run.

function contact()
{
    $from = $_POST['email'];
    $headers = "From: $from\r\nReply-To: $from";
    // ruleid: php-tainted-mail-header-injection
    mail('support@example.com', 'Contact', $_POST['message'], $headers);
    // ruleid: php-tainted-mail-header-injection
    mail('support@example.com', 'Contact', 'Body', 'From: ' . $_POST['name'] . ' <noreply@example.com>');
    // ruleid: php-tainted-mail-header-injection
    mail('support@example.com', 'Contact', 'Body', ['From' => 'noreply@example.com', 'Reply-To' => $_POST['email']]);
}

function safe()
{
    $from = filter_var($_POST['email'], FILTER_VALIDATE_EMAIL);
    if ($from === false) {
        return;
    }
    // ok: php-tainted-mail-header-injection
    mail('support@example.com', 'Contact', 'Body', 'Reply-To: ' . $from);
    // ok: php-tainted-mail-header-injection
    mail('support@example.com', 'Contact', $_POST['message'], 'From: noreply@example.com');
    // ok: php-tainted-mail-header-injection
    mail('support@example.com', 'Contact', $_POST['message']);
}

// ---- Adversarial cases ----
function adv5_m1() {
  // ruleid: php-tainted-mail-header-injection
  mail('a@b.c', 'Hi', 'body', 'From: ' . $_POST['email']); }
function adv5_m2() {
  // ok: php-tainted-mail-header-injection
  $e = filter_var($_POST['email'], FILTER_VALIDATE_EMAIL); if (!$e) { die(); } mail('a@b.c', 'Hi', 'body', 'From: ' . $e); }

// Flows across functions and classes (cross-file taint analysis, Opengrep 2.1).
trait TaintedMailHeaderInjectionFlowTrait
{
    public function runFromTrait($v)
    {
        // ruleid: php-tainted-mail-header-injection
        mail('support@example.com', 'Contact', 'Body', 'From: ' . $v);
    }
}

class TaintedMailHeaderInjectionFlowController
{
    use TaintedMailHeaderInjectionFlowTrait;

    private TaintedMailHeaderInjectionFlowService $service;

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
        // ruleid: php-tainted-mail-header-injection
        mail('support@example.com', 'Contact', 'Body', 'From: ' . $v);
    }

    public function valueThroughMethod()
    {
        $v = $this->sameValue($_GET['value']);
        // ruleid: php-tainted-mail-header-injection
        mail('support@example.com', 'Contact', 'Body', 'From: ' . $v);
    }

    public function constantReturnedByMethod()
    {
        $v = $this->fixedValue($_GET['value']);
        // ok: php-tainted-mail-header-injection
        mail('support@example.com', 'Contact', 'Body', 'From: ' . $v);
    }

    public function numberReturnedByMethod()
    {
        $v = $this->numericValue($_GET['value']);
        // ok: php-tainted-mail-header-injection
        mail('support@example.com', 'Contact', 'Body', 'From: ' . $v);
    }

    public function sinkInService()
    {
        $this->service->run($_GET['value']);
    }

    public function sinkInStaticMethod()
    {
        TaintedMailHeaderInjectionFlowService::runStatic($_GET['value']);
    }

    public function numberGivenToService()
    {
        $this->service->runChecked((int) $_GET['value']);
    }

    private function runWith($v)
    {
        // ruleid: php-tainted-mail-header-injection
        mail('support@example.com', 'Contact', 'Body', 'From: ' . $v);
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

class TaintedMailHeaderInjectionFlowService
{
    public function run($v)
    {
        // ruleid: php-tainted-mail-header-injection
        mail('support@example.com', 'Contact', 'Body', 'From: ' . $v);
    }

    public static function runStatic($v)
    {
        // ruleid: php-tainted-mail-header-injection
        mail('support@example.com', 'Contact', 'Body', 'From: ' . $v);
    }

    public function runChecked($v)
    {
        // ok: php-tainted-mail-header-injection
        mail('support@example.com', 'Contact', 'Body', 'From: ' . $v);
    }
}

function tainted_mail_header_injection_flow_function($v)
{
    // ruleid: php-tainted-mail-header-injection
    mail('support@example.com', 'Contact', 'Body', 'From: ' . $v);
}

tainted_mail_header_injection_flow_function($_POST['value']);
