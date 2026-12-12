<?php
// Annotated test file for php-tainted-mail-additional-parameters. Deliberately vulnerable: do not run.

function send()
{
    $sender = $_POST['from'];
    // ruleid: php-tainted-mail-additional-parameters
    mail('a@example.com', 'Hi', 'Body', '', '-f' . $sender);
    // ruleid: php-tainted-mail-additional-parameters
    mail('a@example.com', 'Hi', 'Body', '', "-f{$_GET['bounce']}");
    // ruleid: php-tainted-mail-additional-parameters
    mail('a@example.com', 'Hi', 'Body', [], '-f' . escapeshellarg($_POST['from']));
}

function safe()
{
    // ok: php-tainted-mail-additional-parameters
    mail('a@example.com', 'Hi', $_POST['body'], '', '-fnoreply@example.com');
    // ok: php-tainted-mail-additional-parameters
    mail($_POST['to'], 'Hi', 'Body');
    $sender = $_POST['from'];
    if (!in_array($sender, ['sales@example.com', 'support@example.com'], true)) {
        return;
    }
    // ok: php-tainted-mail-additional-parameters
    mail('a@example.com', 'Hi', 'Body', '', '-f' . $sender);
}

// ---- Adversarial cases ----
function adv5_cmd11() {
  // ruleid: php-tainted-mail-additional-parameters
  mail('a@b.c', 's', 'm', '', '-f' . $_POST['from']); }

// Flows across functions and classes (cross-file taint analysis, Opengrep 2.1).
trait TaintedMailAdditionalParametersFlowTrait
{
    public function runFromTrait($v)
    {
        // ruleid: php-tainted-mail-additional-parameters
        mail('a@example.com', 'Hi', 'Body', '', '-f' . $v);
    }
}

class TaintedMailAdditionalParametersFlowController
{
    use TaintedMailAdditionalParametersFlowTrait;

    private TaintedMailAdditionalParametersFlowService $service;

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
        // ruleid: php-tainted-mail-additional-parameters
        mail('a@example.com', 'Hi', 'Body', '', '-f' . $v);
    }

    public function valueThroughMethod()
    {
        $v = $this->sameValue($_GET['value']);
        // ruleid: php-tainted-mail-additional-parameters
        mail('a@example.com', 'Hi', 'Body', '', '-f' . $v);
    }

    public function constantReturnedByMethod()
    {
        $v = $this->fixedValue($_GET['value']);
        // ok: php-tainted-mail-additional-parameters
        mail('a@example.com', 'Hi', 'Body', '', '-f' . $v);
    }

    public function numberReturnedByMethod()
    {
        $v = $this->numericValue($_GET['value']);
        // ok: php-tainted-mail-additional-parameters
        mail('a@example.com', 'Hi', 'Body', '', '-f' . $v);
    }

    public function sinkInService()
    {
        $this->service->run($_GET['value']);
    }

    public function sinkInStaticMethod()
    {
        TaintedMailAdditionalParametersFlowService::runStatic($_GET['value']);
    }

    public function numberGivenToService()
    {
        $this->service->runChecked((int) $_GET['value']);
    }

    private function runWith($v)
    {
        // ruleid: php-tainted-mail-additional-parameters
        mail('a@example.com', 'Hi', 'Body', '', '-f' . $v);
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

class TaintedMailAdditionalParametersFlowService
{
    public function run($v)
    {
        // ruleid: php-tainted-mail-additional-parameters
        mail('a@example.com', 'Hi', 'Body', '', '-f' . $v);
    }

    public static function runStatic($v)
    {
        // ruleid: php-tainted-mail-additional-parameters
        mail('a@example.com', 'Hi', 'Body', '', '-f' . $v);
    }

    public function runChecked($v)
    {
        // ok: php-tainted-mail-additional-parameters
        mail('a@example.com', 'Hi', 'Body', '', '-f' . $v);
    }
}

function tainted_mail_additional_parameters_flow_function($v)
{
    // ruleid: php-tainted-mail-additional-parameters
    mail('a@example.com', 'Hi', 'Body', '', '-f' . $v);
}

tainted_mail_additional_parameters_flow_function($_POST['value']);
