<?php
// Annotated test file for php-tainted-xpath-injection. Deliberately vulnerable: do not run.

function findUser(DOMDocument $doc)
{
    $xpath = new DOMXPath($doc);
    $name = $_POST['user'];
    // ruleid: php-tainted-xpath-injection
    $nodes = $xpath->query("//user[name='$name' and password='" . $_POST['pass'] . "']");
    // ruleid: php-tainted-xpath-injection
    $count = $xpath->evaluate('count(//item[@cat="' . $_GET['cat'] . '"])');
    return [$nodes, $count];
}

function simple(SimpleXMLElement $xml)
{
    // ruleid: php-tainted-xpath-injection
    return $xml->xpath('//book[author="' . $_GET['author'] . '"]');
}

function safe(DOMDocument $doc, SimpleXMLElement $xml, PDO $pdo)
{
    $xpath = new DOMXPath($doc);
    // ok: php-tainted-xpath-injection
    $a = $xpath->query('//item[@id=' . (int) $_GET['id'] . ']');
    // ok: php-tainted-xpath-injection
    $b = $xml->xpath('//book');
    $cat = $_GET['cat'];
    if (!preg_match('/^[a-z]+$/', $cat)) {
        return null;
    }
    // ok: php-tainted-xpath-injection
    $c = $xpath->query("//item[@cat='$cat']");
    // ok: php-tainted-xpath-injection
    $d = $pdo->query('SELECT 1');
    return [$a, $b, $c, $d];
}

// ---- Adversarial cases ----
function adv5_xp1($xp) {
  // ruleid: php-tainted-xpath-injection
  $xp->query("//user[name='" . $_GET['n'] . "']"); }
function adv5_xp2($xml) {
  // ruleid: php-tainted-xpath-injection
  $xml->xpath("//user[@id='{$_GET['id']}']"); }

// Flows across functions and classes (cross-file taint analysis, Opengrep 2.1).
trait TaintedXpathInjectionFlowTrait
{
    public function runFromTrait($v)
    {
        // ruleid: php-tainted-xpath-injection
        $this->xpath->query("//user[name='$v']");
    }
}

class TaintedXpathInjectionFlowController
{
    use TaintedXpathInjectionFlowTrait;

    private TaintedXpathInjectionFlowService $service;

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
        // ruleid: php-tainted-xpath-injection
        $this->xpath->query("//user[name='$v']");
    }

    public function valueThroughMethod()
    {
        $v = $this->sameValue($_GET['value']);
        // ruleid: php-tainted-xpath-injection
        $this->xpath->query("//user[name='$v']");
    }

    public function constantReturnedByMethod()
    {
        $v = $this->fixedValue($_GET['value']);
        // ok: php-tainted-xpath-injection
        $this->xpath->query("//user[name='$v']");
    }

    public function numberReturnedByMethod()
    {
        $v = $this->numericValue($_GET['value']);
        // ok: php-tainted-xpath-injection
        $this->xpath->query("//user[name='$v']");
    }

    public function sinkInService()
    {
        $this->service->run($_GET['value']);
    }

    public function sinkInStaticMethod()
    {
        TaintedXpathInjectionFlowService::runStatic($_GET['value']);
    }

    public function numberGivenToService()
    {
        $this->service->runChecked((int) $_GET['value']);
    }

    private function runWith($v)
    {
        // ruleid: php-tainted-xpath-injection
        $this->xpath->query("//user[name='$v']");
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

class TaintedXpathInjectionFlowService
{
    public function run($v)
    {
        // ruleid: php-tainted-xpath-injection
        $this->xpath->query("//user[name='$v']");
    }

    public static function runStatic($v)
    {
        // ruleid: php-tainted-xpath-injection
        $this->xpath->query("//user[name='$v']");
    }

    public function runChecked($v)
    {
        // ok: php-tainted-xpath-injection
        $this->xpath->query("//user[name='$v']");
    }
}

function tainted_xpath_injection_flow_function($v)
{
    // ruleid: php-tainted-xpath-injection
    $this->xpath->query("//user[name='$v']");
}

tainted_xpath_injection_flow_function($_POST['value']);
